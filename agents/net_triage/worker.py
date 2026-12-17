"""Compatibility entrypoint forwarding to services.workers.net_triage.worker."""

from services.workers.net_triage.worker import SAMPLE_LOG, fetch_and_unwrap, main

__all__ = ["SAMPLE_LOG", "fetch_and_unwrap", "main"]

if __name__ == "__main__":
    main()
