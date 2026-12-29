# How Attack Stack works

This page is for people who want to change Attack Stack or know where its odds come from. To use the app, read the [README](../README.md).

- [The code](#the-code)
- [When the defender starts](#when-the-defender-starts)
- [How both sides work at once](#how-both-sides-work-at-once)
- [The odds](#the-odds)
- [How new scenarios stay fair](#how-new-scenarios-stay-fair)
- [Add an attack](#add-an-attack)
- [Add new scenarios for an attack](#add-new-scenarios-for-an-attack)
- [Test it](#test-it)

## The code

|                   Folder | What it does                                                       |
|-------------------------:|--------------------------------------------------------------------|
|     `attackstack/engine` | The simulated machines, the clock and the built-in rules           |
|  `attackstack/scenarios` | One file for each attack: its moves, commands and lessons          |
| `attackstack/variations` | One file for each attack: its extra obstacles and settings         |
|         `attackstack/ai` | AI connections, the two agents, the explanations and new scenarios |
|     `attackstack/server` | The local web server                                               |
|        `attackstack/web` | The pages. Shared colors, type and spacing are in `theme.css`      |
|                `desktop` | The Windows app and its installer                                  |

The engine decides what is possible and what happens. An agent only picks one of the possible
moves and says why, so it cannot invent a command or a result. Each agent sees only its own
machine. For each move it reads a `guide`, which says what the move can and cannot do without giving
away how it will turn out.

## When the defender starts

The attacker works alone until one of its moves sets off an alert, because a real defender has no reason to look before then. So the head start depends on the attack:

|                Attack |                            Moves nobody notices                             | What sets off the alert                                        |
|----------------------:|:---------------------------------------------------------------------------:|----------------------------------------------------------------|
| SSH password guessing |                         Scanning for open services                          | Many failed logins                                             |
|         SQL injection |                            Trying an odd search                             | A search that contains database commands or takes far too long |
|             Web shell |              Finding the upload form and uploading the program              | The website's own account runs a command                       |
|            Ransomware | Signing in with the stolen password, looking around, sometimes adding a key | A new program on the server, or a change to the backups        |
|              Phishing |                         Making the fake login page                          | Staff report the email                                         |
|      Leaked cloud key |                       Finding the key in public code                        | The key is used from an unknown address                        |
|     Denial of service |             Renting devices, sometimes looking for a slow page              | The flood itself                                               |

Somebody then looks at the alert after 0, 2, 4 or 6 minutes, and the timeline shows "Alert not seen yet" until they do. A person who defends waits two
minutes at most. The defender is told what the alert was, but not how long the attacker had been at work. A move that only wastes the attacker's time also
brings the defender in.

## How both sides work at once

- `Run.begin` starts a move for the side that is free, and `Run.land` moves the clock to the next result. `Run.play` does both until somebody has to
  choose.
- `to_move` is the side that is free to choose, or `None` while everybody is busy. The clock only moves in `land`, so the time an AI or a person takes to
  answer changes nothing.
- A move takes its `seconds`, give or take 20%, or exactly that long if it is `steady`. What it does is worked out when it ends, from the state at that moment.
- **`stops`** says when a move cannot go on. If it is true at the start, the command is refused within 20 seconds. If it becomes true because the other
  side finished something, the move is cut off there and then. `run` must fail whenever `stops` is true.
- **`begins`** sets what is true as soon as a move starts, such as the first line in a log.
- **`part`** keeps what a move had achieved when it was cut off, such as 43% of the files. **`size`** makes a move longer or shorter, such as the rest of a copy.
- A win for the attacker means all of the files or records. For denial of service it means that the shop was down for 30 minutes without a break.
- When a person plays and the other side is secret, the page gets only their own moves. It is not told that the other side finished something or was cut off.

`tests/test_live.py` checks all of this for every attack.

## The odds

These are the shares of games the attacker wins in the standard scenarios when the built-in rules play both sides, over 3,000 games each:

|                Attack | Attacker wins | Based on                                                                                                                                                                                                                                                                                                                                                                                                           |
|----------------------:|:-------------:|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| SSH password guessing |      34%      | Balance between the two sides, not published figures                                                                                                                                                                                                                                                                                                                                                               |
|         SQL injection |      48%      | Balance, as above                                                                                                                                                                                                                                                                                                                                                                                                  |
|             Web shell |      47%      | Balance, as above                                                                                                                                                                                                                                                                                                                                                                                                  |
|            Ransomware |      43%      | Balance, as above                                                                                                                                                                                                                                                                                                                                                                                                  |
|     Denial of service |      24%      | A [Kaspersky survey](https://media.kasperskydaily.com/wp-content/uploads/sites/92/2019/02/19082456/IT_Risks_Survey_Report_Threat_of_DDoS_Attacks.pdf) of companies: 24% of attacks made a service completely unavailable                                                                                                                                                                                           |
|      Leaked cloud key |      44%      | Our estimate of 43%: 59% of leaked test keys were used ([Clutch Security's test](https://www.clutch.security/blog/the-day-we-unveiled-the-secret-rotation-illusion), as [reported here](https://galacticnaut.substack.com/p/gone-in-60-seconds-your-api-keys-in-flight)), and 73% of cloud incidents went after data ([Google](https://services.google.com/fh/files/misc/cloud_threat_horizons_report_h12026.pdf)) |
|              Phishing |      39%      | Real rates for each step, listed below. No published figure covers a whole campaign                                                                                                                                                                                                                                                                                                                                |

In phishing, each step has its own chance:

- 1.57% of the people who get the email type their password ([Pistachio](https://www.helpnetsecurity.com/2026/09/11/pistachio-employee-phishing-risk-report/)).
- 20% report the email ([Verizon](https://www.verizon.com/business/resources/reports/2024-dbir-data-breach-investigations-report.pdf)).
- 73% of accounts have a second factor ([Okta](https://www.okta.com/newsroom/articles/secure-sign-in-trends-report-2026/)).
- 5% of approval floods end with a tap on Approve ([Cisco](https://blog.talosintelligence.com/how-are-attackers-trying-to-bypass-mfa/)).

Real odds depend on who is attacked. Denial of service by political groups, for example, disrupts far less: ENISA counted
[2% of hacktivist incidents](https://www.enisa.europa.eu/news/etl-2025-eu-consistently-targeted-by-diverse-yet-convergent-threat-groups).
How fast each side acts, and how often a cloud provider restricts a leaked key by itself, are estimates.

## How new scenarios stay fair

Before a new scenario starts, the app plays it hundreds of times with the built-in rules. Extra obstacles cost the attacker time, so the app lets the attacker
work faster, or slower, until the odds are close to that attack's usual ones. The wait after an alert stays the same. `at_pace` and `balance` in
`engine/variation.py` do this. Mixes that cannot be made fair are left out, although every mix that is allowed today can be.

An AI that writes a new scenario never writes commands or rules, and the app checks its answer. Without a service, or if the service fails, the app combines a
prepared setting with random obstacles.

A scenario that a user builds can be one-sided. Only a mix that leaves the attacker nothing to try is blocked.

## Add an attack

Write a new file in `attackstack/scenarios` and list it in that folder's
`__init__.py`. The agents, all three ways to play and the tests then cover it. Each move has a `guide`
for the agents to read before choosing, and a `lesson` for afterwards. It also lists what a person can
type for it (`typed`, described in `engine/shell.py`). A few weak ideas (`decoy`) are offered only to
people.

These settings shape an attack's odds:

- **`weight`** on each move is how strongly the built-in rules prefer it. AI agents never see it.
- **`alert`** on an attacker's move is what the defender's monitoring reports. The first one ends the head start. Leave it out for a quiet move.
- **`seconds`** on each move is how long it usually takes. Use a realistic time, because the race between the two sides decides most runs.
- **`delays`** is how often somebody looks at the alert after 0, 1, 2 and so on times `look_after`, which is two minutes.
- **`fair_delay`** is the longest of those waits when a person defends.
- **`cleanup_turns`** is how many moves the defender has left once the attacker can do nothing more.

The tests check that built-in attackers win between 25% and 57% of runs, and that a person who defends can always look
and act before the quickest attacker is done. For that second check, add the new attack to `QUICKEST` and `ANSWERS` in
`tests/test_live.py`, and to `STOPPED` there for a move that the defender can cut off. If chance alone can stop the attack, set those facts in `LUCKY_WORLD` there too. If the odds follow
published figures, put their own range in `REAL_LIFE_ODDS` in `tests/test_scenarios.py`, which replaces the usual one, and add the source to [The odds](#the-odds).

## Add new scenarios for an attack

Add a file in `attackstack/variations` and list it in that folder's `__init__.py`. It holds:

- **`obstacles`**: what blocks which moves, how the attacker gets around it, and how the defender fixes it.
- **`guardrails`**: protections that are on from the start. `not_with` lists obstacles that would make the mix unfair, and `never_with` lists protections that would leave no
  attack to play.
- **`words`** and **`names`**: what an AI may rename, and what those words replace in the standard scenario.
- **`prepared`**: settings for when no AI is used.
- **`target`**: how often the attacker should win.

Each obstacle, guardrail and word also has a `label`, which is its name on the page where users build scenarios.

`tests/test_variations.py` then checks that each obstacle can be beaten and fixed, that no old names are left, that commands can be typed, and that the odds are fair.

## Test it

```
uv run pytest
uv run ruff check
```
