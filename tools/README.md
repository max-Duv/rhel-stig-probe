# Tools

Developer utilities for `rhel-stig-probe`.

## benchmark.py — Pipeline Performance Benchmark

Generates synthetic XCCDF results XML and measures the full pipeline:
parsing → classification → summarization → all 15 output writers.

### Usage

```bash
# Default: benchmark at 100, 500, and 1000 rules
python tools/benchmark.py

# Custom rule counts
python tools/benchmark.py --rules 500
python tools/benchmark.py --rules 100 500 1000 2000

# JSON output for scripting/CI
python tools/benchmark.py --rules 500 --json

# Keep temporary files for inspection
python tools/benchmark.py --rules 100 --keep
```

### What It Measures

| Phase | Description |
|-------|-------------|
| `generate_xml` | Time to build synthetic XCCDF XML in memory |
| `parse_xccdf` | Time to parse XML into `ScapRuleResult` objects |
| `classify` | Time to classify findings (merge SCAP + probes, determine status) |
| `summarize` | Time to compute summary statistics |
| `build_doc` | Time to assemble the scan document dict |
| `write_total` | Total time for all 15 output writers |

Per-writer breakdown is shown for the largest rule count, with a bar chart
showing relative cost of each writer (HTML is typically the slowest due to
embedded JavaScript and NIST data).

**Memory**: peak RSS via `tracemalloc` (Python-only allocations).

### Sample Output

```
=========================================================================
  Rules  Findings    XML Size    Out Size   Peak Mem     Total     Parse     Write
-------------------------------------------------------------------------
    100        67     29.1 KB    311.8 KB     3.2MB   0.187s   0.012s   0.142s
    500       334    145.3 KB      1.3 MB     8.7MB   0.562s   0.048s   0.421s
   1000       667    290.5 KB      2.5 MB    15.1MB   1.034s   0.091s   0.812s
=========================================================================
```
