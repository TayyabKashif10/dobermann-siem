# How the SIEM decides

A log line is almost never proof. The SIEM therefore scores *lines of activity*, not lines of log:

    event -> who is behind it -> signals -> case -> features -> risk -> incident

| Step | File | What it does |
|---|---|---|
| Who | `actors.py` | Follows the trail back: VPN pool address to person and internet address, jump host to whoever typed `ssh`, web server's query to the visitor, `root` to the sudo user |
| Normal | `baseline.py` | Counts who does what, per group of colleagues, and measures surprise in bits |
| Signals | `sensors.py`, `language.py` | About 100 behaviours, most needing several events: guessing over a day, a password reset followed by a login, files read and then replaced, records fetched by number. Each has a weight and an ATT&CK technique |
| Cases | `cases.py` | Joins signals that share a person, machine or address, across hosts. A quiet case closes after 1 hour, or 12 if its evidence is strong |
| Risk | `model.py` | Anomaly detection: how far the case is from cases of normal work (Mahalanobis distance). At the alarm limit the risk is exactly 50 |
| Incident | `incidents.py`, `engine.py` | Priority, story, reasons, advice; survives restarts |

A few findings set a minimum risk whatever the model says, as fixed policy rules separate from the anomaly detection: a decoy opened, a log altered, commands run
through a web form, a firewall opened, approving one's own payment, an account of nobody who works here, one
person's account used at another person's desk (borrowing an absent close colleague's desk, or IT helping, is fine).

**Priority** combines how much the touched things matter, how many attack stages succeeded, and the risk.
Attempts that were only refused are P3 or P4. P1 critical, P2 high, P3 medium, P4 low.

**Cutting off.** Raising an incident also cuts off whoever did something notable in it: people's accounts,
their workstations and internet addresses, never servers, service accounts or the accounts that were merely
attacked. `respond.py` asks the company and records what it confirmed. This applies to every priority, so a
false alarm locks somebody out until you restore them; `response` in `siem.yaml` limits it to urgent
incidents or turns it off.

**Learning.** Events become part of "normal" 15 minutes later, unless they were refused or their actor is
under suspicion. Closing an incident as a false positive teaches its events to the baseline. That quiets
findings based on rarity; it does not switch off fixed ones such as a decoy.

**Tuning** without code: `siem.yaml` holds decoys, documents with passwords, host criticality and time windows.

## How the anomaly detection works

The model learns only from normal work. No attack and no attack label is used to fit it or to set its
alarm limit; attacks are used only to test it. `normal_only` in `model.py` stops training if a hostile
recording gets in.

1. The baseline learns the habits in the recorded normal work.
2. Normal sessions are replayed through the real detector in three ways: alone, as whole simulated days, and as
   *unfamiliar* work, with habits that never saw this kind of work. The last teaches the model what harmless but
   new work looks like. Each case gives 35 features: how strong the evidence is, how unusual the steps are, which
   attack stages. Who somebody is (contractor, service account) is not one of them.
3. The model keeps their average, their spread and how the features vary together; every kind of work counts the
   same. The Mahalanobis distance of a new case says how far it is from that. The model's two settings are those
   that best expect a kind of work left out of it.
4. The alarm limit is the distance that at most 1% of normal sessions exceed, and at most 5% of the sessions of a
   kind of work the model was made without.

`risk = 1 / (1 + (limit / distance)^4)`

The precise name is **one-class anomaly detection**, or novelty detection. It is often called unsupervised,
but the training data is known to be normal, so "trained on normal work only" is the exact claim.

**What is not claimed:** that the SIEM knows nothing about attacks. The model looks at signals, and the
sensors that produce them are hand-written, with weights chosen by hand. They were tuned earlier on these
same recordings, attacks included. Only the step from signals to risk is learned. Test results on attacks also
led to better sensors, to two fixed rules, and to dropping one version that let an attack through.

## Training

`python -m dobermann.siem train` learns from the recordings in under a minute. With `--record` it first
plays the kinds of ordinary work in `lab/routines.py` (and 41 kinds of attack, for testing) in private copies of
the company, over the real protocols, and collects the real logs; that takes about 15 minutes.

**When the company starts doing a new kind of work, add it to `lab/routines.py` and record again**, then check the
attacks too: teaching more work also makes some attacks look more normal. Kinds listed in `KEPT_BACK` are never
learned. They exist only to measure how truly unfamiliar work fares, so do not tune anything on them.

## Measured results (25 December 2026)

| Test | Attacks missed | Normal work reported |
|---|---|---|
| New sessions of known kinds of work; 1771 attacks | 2.5% | 0.3% |
| The same inside simulated busy days | 2.0% | 3.4% |
| The same without the fixed minimum risks | 6.3% | 0.3% |
| A kind of work left out of training (56 kinds in turn) | | 3.3% |
| **Ten kinds of work kept back from everything** | | **17%** |
| Exercise catalogue, live, 3 rounds, staff at work | 0 of 27 | 0 of 6 controls |
| The nine attacks of the attack dashboard, live, staff at work | 0 of 9 | |
| Simulated staff alone, live, about 14,500 events | | nothing raised |

The row in bold is the honest figure for unfamiliar work. The 3.3% above it is too rosy, because the sensors were
improved while looking at some of those kinds. The first version of the anomaly detection reported 45% of the
same kept-back sessions, and missed 0.06% of the attacks: fewer false alarms were partly paid for with misses.

### Read these with care

- **Unfamiliar work is still reported about one time in six**, and an incident cuts people off. Most: printing many
  copies, the helpdesk unlocking many accounts, customers who mistype their password four times, and changing many
  vehicle records at once.
- Some harmless work cannot be told from an attack by its logs. When the kept-back kinds were learned as well, the
  password-guessing attack of the dashboard went unnoticed, because customers forgetting passwords had made it
  normal. That version was dropped.
- Missed most: a helpdesk reset followed by a login from outside (36%; it looks like helping a colleague who is
  travelling), short password guessing (23%), files taken or left anonymously on the FTP server (16%).
- Of the known kinds, network maintenance is reported most (13% of sessions). The simulated staff only do simple office work (web, mail, ERP, file shares) and
  never maintenance, so the live test with staff alone is an easy one.
- The same author wrote the attacks, the ordinary work and the sensors, and tuned the sensors on the recordings
  except the kept-back work. There is no independent blind test of attacks. Expect worse on attacks by someone else.
- An attack that causes no signal is invisible, however unusual it is: the model only sees what the sensors notice.
- The catalogue was kept out of training, but was known while the sensors were written.
- One shipment looked up by number on the open API looks exactly like a customer's own lookup.
- A company rebuilt with other people or hosts needs `train` again before the baseline fits.
