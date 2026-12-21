"""Allow running as `python -m rhel_stig_probe`."""
from rhel_stig_probe.cli import main

raise SystemExit(main())
