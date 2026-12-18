"""Thread-safe sliding-window request & token-budget limiter (OWASP LLM10)."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Tuple


@dataclass(frozen=True)
class BudgetDecision:
    allowed: bool
    owasp_llm_id: str
    reason: str
    effective_max_tokens: int
    window_tokens_used: int
    window_requests_used: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "owasp_llm_id": self.owasp_llm_id,
            "reason": self.reason,
            "effective_max_tokens": self.effective_max_tokens,
            "window_tokens_used": self.window_tokens_used,
            "window_requests_used": self.window_requests_used,
        }


class SlidingWindowRateBudget:
    """Enforces per-principal rolling request counts, token budgets, and completion caps."""

    def __init__(
        self,
        window_seconds: int = 60,
        max_requests_per_window: int = 30,
        max_tokens_per_window: int = 12000,
        hard_max_tokens_per_call: int = 512,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_requests_per_window = max_requests_per_window
        self.max_tokens_per_window = max_tokens_per_window
        self.hard_max_tokens_per_call = hard_max_tokens_per_call
        self._events: Dict[str, Deque[Tuple[float, int]]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def estimate_tokens(text: str) -> int:
        return max(1, (len(text) + 3) // 4)

    def check_and_consume(
        self,
        principal_id: str,
        prompt_text: str,
        requested_max_tokens: int = 256,
    ) -> BudgetDecision:
        with self._lock:
            now = time.time()
            cutoff = now - self.window_seconds
            history = self._events.setdefault(principal_id, deque())
            while history and history[0][0] <= cutoff:
                history.popleft()

            capped_completion = min(
                max(1, int(requested_max_tokens)), self.hard_max_tokens_per_call
            )
            est_cost = self.estimate_tokens(prompt_text) + capped_completion
            used_reqs = len(history)
            used_tokens = sum(tok for _, tok in history)

            if used_reqs >= self.max_requests_per_window:
                return BudgetDecision(
                    allowed=False,
                    owasp_llm_id="LLM10:2025",
                    reason=(
                        f"Request rate limit exceeded for '{principal_id}' "
                        f"({used_reqs}/{self.max_requests_per_window} requests in {self.window_seconds}s)"
                    ),
                    effective_max_tokens=0,
                    window_tokens_used=used_tokens,
                    window_requests_used=used_reqs,
                )

            if used_tokens + est_cost > self.max_tokens_per_window:
                return BudgetDecision(
                    allowed=False,
                    owasp_llm_id="LLM10:2025",
                    reason=(
                        f"Token budget exceeded for '{principal_id}' "
                        f"({used_tokens + est_cost}/{self.max_tokens_per_window} tokens in {self.window_seconds}s)"
                    ),
                    effective_max_tokens=0,
                    window_tokens_used=used_tokens,
                    window_requests_used=used_reqs,
                )

            history.append((now, est_cost))
            return BudgetDecision(
                allowed=True,
                owasp_llm_id="NONE",
                reason="Within sliding-window rate and token budget",
                effective_max_tokens=capped_completion,
                window_tokens_used=used_tokens + est_cost,
                window_requests_used=used_reqs + 1,
            )
