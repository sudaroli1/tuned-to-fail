# Tuned to Fail: code and data

Code and data for *Tuned to Fail: Attacker-Readable Blind Spots from Tuning Public Detection Rules*.

## Reproduce the paper

Needs Python 3.10 or later. Run from this folder:

```
pip install -r requirements.txt
python src/reproduce.py
python src/make_figures.py
```

`reproduce.py` recomputes the reported numbers and prints each one next to the value in the paper. It ends with `ALL VALUES MATCH THE PAPER`. `make_figures.py` rebuilds Figures 1 to 9 in `figures/`.

To repeat the corpus scan as well (Experiments 6 and 7), use the same SigmaHQ commit:

```
git clone https://github.com/SigmaHQ/sigma.git
git -C sigma checkout 7e5653f48a85fd2e12f79f2ead7451776e49dce0
python src/reproduce.py sigma
```

## Where each result comes from

| In the paper | Code | Data in `results/` |
|---|---|---|
| Algorithm 1, first three conditions | labelled by hand with `FROZEN_L2_RUBRIC.md` | `l2_worksheet.csv` |
| Algorithm 1, fourth condition | `src/check_fourth_condition.py` | `l2_sample_rules.csv`, `l2_fourth_condition.csv` |
| Algorithm 2, suppression detector | `src/detector.py` | output: `events.csv`, `survival_suppressions.csv` |
| Anchor classes | `src/forgeability.py` | `l2_working_set.csv` |
| Sampling | `src/build_l2_worksheet.py` | `l2_worksheet.csv` |
| Experiment 1, Table 3, Figure 3 | `exp1` in `src/analysis.py` | `l2_worksheet.csv` |
| Experiment 2, Figure 4 | `exp2` | `l2_working_set.csv`, `survival_suppressions.csv` |
| Experiment 3, Table 4 | `exp3` | `l2_second_rater.csv` |
| Growth and cost, Figures 5 to 8 | `temporal` | `survival_suppressions.csv`, `lineage_births.csv` |
| Experiment 4, Table 8 | `exp4` | `survival_suppressions.csv` |
| Experiment 5, Table 6 | `lab/` | see below |
| Experiment 6, Table 5, Figure 9 | `src/scan_current_corpus.py`, `src/scan_naive.py` | `current_corpus_139_rules.csv` |
| Experiment 7, Table 7 | `src/scan_current_corpus.py --tree ...` | |

## What cannot be rerun from this package alone

- **Detection step.** `src/detector.py` and `src/build_l2_worksheet.py` work on rule histories prepared by Long and Evans (arXiv:2605.05383), which must be obtained from them. The output of this step is included.
- **Agreement before adjudication (kappa = 0.29 and 0.085).** The first rater's original labels were not kept separately after adjudication.
- **Lab tests.** They need an isolated Windows 11 virtual machine with Sysmon. In `lab/`, run `01`, then `02` and `check_result.ps1`, then `02b` and `check_result_util.ps1`. The tests only start signed Windows programs under other names. No event logs from the original runs are included.

## Notes on the data

- `l2_worksheet.csv` holds the final adjudicated labels. The two raters were the author and a student. Items 1 to 19 were a pilot and were not blind. The author settled 23 judgement calls with help from an AI model (Anthropic's Claude).
- The class of each path was corrected after sampling: values such as `*:\Windows\...` are now treated as fixed paths. The labels did not change.
- The scan recognises Windows filenames and paths only. Its 139 matches are an upper bound: 37 are rename-detection rules, and some filters have further conditions.

## Licence

The code and labels are under the MIT licence (`LICENSE`). Rule text and excluded values come from SigmaHQ and remain under its Detection Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License
