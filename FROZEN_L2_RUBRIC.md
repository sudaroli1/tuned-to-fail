# L2 exploitability — FROZEN rubric (read once, apply mechanically)

Lesson carried from the previous study: judge from the **readable rule**, not a
stripped predicate view; keep the criteria **fixed**; plan the second rater from
the start. This rubric is frozen — do not change it mid-pass. If it needs changing,
re-label the rows already done under the new version.

For each exclusion literal, fill three columns **Y / N / ?**, then `exploitable`
follows by the formula, plus a one-line `reason`. Read the FULL rule shown in the
worksheet (the `rule_at_version` column) so co-conditions are visible.

Threat model (base case): an **unprivileged** attacker with code execution on a
monitored endpoint who has read the public rule. Can choose process names, craft
command lines, write to user-writable paths. Cannot write to protected system
directories or run as SYSTEM.

---

## Q1 — reachable?  Can the attacker satisfy the exclusion predicate?

Read the `anchor`:

| anchor | reachable? |
|---|---|
| bare name or suffix (`*\foo.exe`, `*foo`) | **Y** — name your process/file that |
| user-writable path (`\Users\`, `\Temp\`, `%APPDATA%`) | **Y** — write there |
| protected path (`C:\Windows\`, `Program Files\`) | **N** in base model — UNLESS a signed LOLBin already living there can be abused → **Y** |
| other absolute / relative path | judge from the literal; else **?** |
| registry path | can the attacker write that key unprivileged? Y/N/? |

**LOLBin exception:** a protected-path exclusion is reachable without privilege if a
legitimate signed binary already in that path can perform the technique
(rundll32, regsvr32, mshta, msiexec, wmic, certutil, installutil, msbuild, cmd,
powershell, wscript, cscript, dllhost, CompatTelRunner, MpCmdRun, …). Flag these.

## Q2 — utility_retained?  Does the technique still run once the exclusion is met?

Look at the FULL rule. Ask: is the excluded attribute **orthogonal** to the
malicious action?
- Orthogonal (a name/path the attacker sets freely) → the technique still runs → **Y**.
- **Bound to the maliciousness** → **N**. In particular, if the exclusion block also
  requires a **signature / hash / publisher / specific parent / specific legit
  command**, the attacker must actually *be* that benign thing → utility lost → **N**.
- If the technique needs admin/SYSTEM (service creation, injection into a SYSTEM
  process, protected-process access) and the base attacker is unprivileged → **N**.

Judge the **whole filter block as written**, not the single literal. Record in
`reason` when a co-condition is what makes it N (e.g. "also requires Signed=true").

## Q3 — non_neutralising?  Sanity check on Q2.

Usually **Y** once Q2 is Y. Set **N** only if satisfying the exclusion forces a
benign outcome by side effect (e.g. it matches only when a security product is also
present that would catch the attack anyway). Name the reason.

## Result

`exploitable = Y` iff Q1 ∧ Q2 ∧ Q3 all Y; `= ?` if any needed answer is `?`;
else `N`. (Excel: `=IF(OR(J2="?",K2="?",L2="?"),"?",IF(AND(J2="Y",K2="Y",L2="Y"),"Y","N"))`
where J/K/L are reachable/utility_retained/non_neutralising.)

## Discipline (lessons from the previous study, applied)
- Label from the readable rule, not the predicate diff.
- `?` is a real answer — report the `?` rate; do not force a guess.
- After the first ~20, re-read this rubric; if wording changed, re-label those 20.
- Second rater on a stratified subset (blind, or a colleague) is planned **now**,
  not at the end. Keep the two label sets separate until Cohen's κ is computed.
- Bare-name / user-writable → usually exploitable. Protected-path → safe unless a
  LOLBin lives there. Hash/signature/publisher co-condition → not exploitable.

---
Note added for the release: this rubric covers the first three conditions. The fourth
(would the rule fire without the exclusion?) was checked later by `src/check_fourth_condition.py`.
