"""Stateless model artifact format verifier & AI-BOM generator (OWASP LLM03)."""

from __future__ import annotations

import hashlib
import io
import json
import pickletools
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_DANGEROUS_PICKLE_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "sys",
        "builtins",
        "__builtin__",
        "socket",
        "webbrowser",
        "ctypes",
        "importlib",
        "pty",
        "commands",
        "runpy",
    }
)

_HIGH_RISK_PLUGIN_PERMS = frozenset(
    {
        "*",
        "shell:exec",
        "fs:write_all",
        "net:unrestricted_egress",
        "db:drop",
        "iam:admin",
    }
)


@dataclass(frozen=True)
class ModelArtifactReport:
    name: str
    detected_format: str
    sha256: str
    approved: bool
    owasp_llm_id: str
    issues: Tuple[str, ...] = ()
    tensor_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "detected_format": self.detected_format,
            "sha256": self.sha256,
            "approved": self.approved,
            "owasp_llm_id": self.owasp_llm_id,
            "issues": list(self.issues),
            "tensor_count": self.tensor_count,
        }


class ArtifactFormatScanner:
    """Zero-execution binary header & static pickle opcode inspector for model files."""

    def __init__(
        self,
        allow_pickle_formats: bool = False,
        max_safetensors_header_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        self.allow_pickle_formats = allow_pickle_formats
        self.max_safetensors_header_bytes = max_safetensors_header_bytes

    @staticmethod
    def scan_pickle_opcodes(raw_bytes: bytes) -> List[str]:
        """Disassemble pickle bytecode via pickletools without executing or unpickling."""
        findings: List[str] = []
        recent_strings: List[str] = []
        try:
            for opcode, arg, _pos in pickletools.genops(io.BytesIO(raw_bytes)):
                opname = opcode.name
                if isinstance(arg, str):
                    recent_strings.append(arg)
                    if len(recent_strings) > 4:
                        recent_strings.pop(0)

                if opname == "GLOBAL" and isinstance(arg, str):
                    mod_name = arg.split()[0].split(".")[0]
                    if mod_name in _DANGEROUS_PICKLE_MODULES:
                        findings.append(f"Dangerous pickle GLOBAL module '{arg}'")
                    else:
                        findings.append(f"Arbitrary pickle GLOBAL callable '{arg}'")
                elif opname == "STACK_GLOBAL":
                    target = (
                        ".".join(recent_strings[-2:])
                        if len(recent_strings) >= 2
                        else "<dynamic>"
                    )
                    findings.append(f"Dynamic pickle STACK_GLOBAL callable '{target}'")
                elif opname in {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"}:
                    findings.append(f"Executable pickle construction opcode '{opname}'")
        except Exception as exc:
            findings.append(f"Malformed pickle stream: {exc}")
        return findings

    def scan_bytes(
        self,
        name: str,
        raw_bytes: bytes,
        expected_sha256: Optional[str] = None,
    ) -> ModelArtifactReport:
        digest = hashlib.sha256(raw_bytes).hexdigest()
        issues: List[str] = []
        lower_name = name.lower()

        if expected_sha256 is not None and not secrets.compare_digest(
            digest, expected_sha256.strip().lower()
        ):
            issues.append(
                f"SHA-256 digest mismatch (expected {expected_sha256.strip().lower()}, got {digest})"
            )

        if raw_bytes[:4] == b"GGUF" and len(raw_bytes) >= 8:
            version = struct.unpack("<I", raw_bytes[4:8])[0]
            if version not in {1, 2, 3}:
                issues.append(f"Unsupported GGUF format version {version}")
            return ModelArtifactReport(
                name=name,
                detected_format="gguf",
                sha256=digest,
                approved=(len(issues) == 0),
                owasp_llm_id="LLM03:2025" if issues else "NONE",
                issues=tuple(issues),
            )

        is_pickle = (
            (len(raw_bytes) >= 2 and raw_bytes[0] == 0x80 and 1 <= raw_bytes[1] <= 5)
            or lower_name.endswith((".pkl", ".pickle", ".pt", ".pth"))
        )
        if is_pickle:
            if not self.allow_pickle_formats:
                issues.append(
                    "Pickle serialization rejected by default; use Safetensors or GGUF"
                )
            issues.extend(self.scan_pickle_opcodes(raw_bytes))
            return ModelArtifactReport(
                name=name,
                detected_format="pickle",
                sha256=digest,
                approved=(len(issues) == 0),
                owasp_llm_id="LLM03:2025",
                issues=tuple(issues),
            )

        if len(raw_bytes) >= 10:
            header_len = struct.unpack("<Q", raw_bytes[:8])[0]
            if 2 <= header_len <= min(
                self.max_safetensors_header_bytes, len(raw_bytes) - 8
            ):
                header_slice = raw_bytes[8 : 8 + header_len]
                if header_slice.startswith(b"{"):
                    try:
                        parsed = json.loads(header_slice.decode("utf-8"))
                        if isinstance(parsed, dict):
                            tensors = [k for k in parsed.keys() if k != "__metadata__"]
                            for t_name in tensors:
                                meta = parsed[t_name]
                                if (
                                    not isinstance(meta, dict)
                                    or "dtype" not in meta
                                    or "data_offsets" not in meta
                                ):
                                    issues.append(
                                        f"Invalid Safetensors tensor descriptor '{t_name}'"
                                    )
                            return ModelArtifactReport(
                                name=name,
                                detected_format="safetensors",
                                sha256=digest,
                                approved=(len(issues) == 0),
                                owasp_llm_id="LLM03:2025" if issues else "NONE",
                                issues=tuple(issues),
                                tensor_count=len(tensors),
                            )
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass

        issues.append("Unrecognized model serialization header")
        return ModelArtifactReport(
            name=name,
            detected_format="unknown",
            sha256=digest,
            approved=False,
            owasp_llm_id="LLM03:2025",
            issues=tuple(issues),
        )

    @staticmethod
    def validate_plugin_scopes(
        plugins: Mapping[str, Iterable[str]],
    ) -> Tuple[bool, List[str]]:
        issues: List[str] = []
        for plugin_name, perms in plugins.items():
            for perm in perms:
                if perm.strip().lower() in _HIGH_RISK_PLUGIN_PERMS:
                    issues.append(
                        f"Plugin '{plugin_name}' requests unrestricted scope '{perm}'"
                    )
        return (len(issues) == 0), issues

    def build_ai_bom(
        self,
        system_name: str,
        artifacts: Sequence[ModelArtifactReport],
        plugins: Optional[Mapping[str, Iterable[str]]] = None,
        license_id: str = "PolyForm-Noncommercial-1.0.0",
    ) -> Dict[str, Any]:
        plugin_map = {k: sorted(v) for k, v in (plugins or {}).items()}
        plugins_ok, plugin_issues = self.validate_plugin_scopes(plugin_map)
        artifacts_ok = all(a.approved for a in artifacts)
        return {
            "bom_format": "Kryptopyle-AI-BOM-v1",
            "generated_at": int(time.time()),
            "system_name": system_name,
            "license": license_id,
            "nist_ai_rmf_functions": ["GOVERN", "MAP"],
            "approved": bool(artifacts_ok and plugins_ok),
            "artifacts": [a.to_dict() for a in artifacts],
            "plugins": plugin_map,
            "plugin_issues": plugin_issues,
        }
