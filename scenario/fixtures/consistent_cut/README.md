# consistent_cut — deterministic 2-VM consistent-cut model and checker

Offline validation of the consistency rule specified in `docs/design/fixtures.md`
(§ consistent-cut 2-VM experiment). Benign, synthetic, stdlib only.

| File | Purpose |
|---|---|
| `cut_check.py` | Simulates two VMs exchanging FIFO sequenced messages through an external witness relay, and checks a cut from per-VM counters + witness log |
| `test_cut.py` | 8 tests: coordinated (consistent, zero in flight), coordinated with one in-flight message (consistent), uncoordinated (orphan receive → inconsistent, fail-closed), determinism, missing counter, witness gap, witness coverage, CLI round-trip |

```bash
python3 cut_check.py simulate --mode coordinated --messages 12 --seed 1 --out ok.json      # exit 0
python3 cut_check.py simulate --mode uncoordinated --messages 12 --seed 1 --out bad.json   # exit 1
python3 cut_check.py check --counters counters.json --witness witness.jsonl
python3 -m unittest -v test_cut
```

Consistency rule: for each direction, the receiving VM's cut must not include a receive
whose send is not in the sending VM's cut (`b_recv_from_a <= a_sent_to_b` and
`a_recv_from_b <= b_sent_to_a`). Messages in flight (`send` in cut, `receive` not) are
allowed and reported as channel state. The witness relay log must be contiguous per
direction (`seq 1..max`) and cover every receive claimed by the receiving VM. Any
violation, missing counter or witness gap fails closed (`consistent:false`).

This module is the offline model/checker; the live 2-VM run on the twin-b EFI lab is
implemented in `scripts/fixtures-lab/efix7_cut.sh` (+ `efix7_cut.py`, `efix7_app.py`,
`efix7_witness.py`) with measured results under `results/boxd/fixtures/efix7/` and
`docs/design/fixtures-lab-results.md`.
