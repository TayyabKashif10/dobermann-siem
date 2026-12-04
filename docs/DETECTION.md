# How the SIEM decides

A log line is almost never proof. The SIEM therefore scores *lines of activity*, not lines of log:

    event -> who is behind it -> signals -> case -> features -> risk -> incident

| Step | File | What it does |
|---|---|---|
| Who | `actors.py` | Follows the trail back: VPN pool address to person and internet address, jump host to whoever typed `ssh`, web server's query to the visitor, `root` to the sudo user |
| Normal | `baseline.py` | Counts who does what, per group of colleagues, and measures surprise in bits |
| Signals | `sensors.py`, `language.py` | About 100 behaviours, most needing several events: guessing over a day, a password reset followed by a login, files read and then replaced, records fetched by number. Each has a weight and an ATT&CK technique |
| Cases | `cases.py` | Joins signals that share a person, machine or address, across hosts. A quiet case closes after 1 hour, or 12 if its evidence is strong |
| Risk | `model.py` | XGBoost boosted trees and an XGBoost random forest, blended with a fixed evidence formula. More evidence can never lower the learned score |
| Incident | `incidents.py`, `engine.py` | Priority, story, reasons, advice; survives restarts |

A few findings set a minimum risk whatever the model says: a decoy opened, a log altered, commands run
through a web form, a firewall opened, approving one's own payment.

**Priority** combines how much the touched things matter, how many attack stages succeeded, and the risk.
Attempts that were only refused are P3 or P4. P1 critical, P2 high, P3 medium, P4 low.

**Learning.** Events become part of "normal" 15 minutes later, unless they were refused or their actor is
under suspicion. Closing an incident as a false positive teaches its events to the baseline. That quiets
findings based on rarity; it does not switch off fixed ones such as a decoy.

**Tuning** without code: `siem.yaml` holds decoys, documents with passwords, host criticality and time windows.

## Training

`python -m dobermann.siem train --record` plays 41 kinds of attack and 32 kinds of ordinary work in
private copies of the company (`lab/`), over the real protocols, at speeds from scripted to human, and
collects the real logs. Episodes are used alone and mixed into simulated days.

## Measured results (25 December 2026)

| Test | Result |
|---|---|
| Kinds of behaviour never trained on, three groupings averaged | equal error rate 1.75%; as it runs, 0.70% of attacks missed, 3.22% of ordinary work reported |
| New recordings of known kinds (792 episodes, new seed) | equal error rate 0.25%; 4 of 409 attacks missed, 1 of 383 ordinary reported |
| Exercise catalogue, live, 5 rounds, staff at work | 45 of 45 detected, 0 of 10 controls reported |
| Simulated staff alone, about 17,000 events | nothing raised |

The threshold counts a miss as three times as bad as a false alarm. "Never trained on" means both the
model and the baseline were built without that kind of behaviour.

### Read these with care

- The same author wrote the practice attacks and the sensors, and the sensors were tuned on the held-out
  errors. There is no independent blind test. Expect somewhat worse on attacks written by someone else.
- The catalogue was kept out of training, but was known while the sensors were written.
- Weakest on unseen kinds: firewall maintenance (reported 45% of the time if never seen before), small
  directory searches, and an administrator misusing their own rights with only one or two commands.
- One shipment looked up by number on the open API looks exactly like a customer's own lookup.
- A company rebuilt with other people or hosts needs time, or `train`, before the baseline fits.
