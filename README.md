# Attack Stack

Attack Stack plays out a cyberattack between two simulated machines. An attacker and a defender take turns once the attacker has set off an alert. You see every command,
the weakness each attack uses, how the defender responds, and how it ends.

Both machines are simulated. The app never scans, attacks or changes a real system.

There are seven attacks:

- **SSH password guessing:** a weak login, an unsafe administrator rule, a planted key and a stolen customer file.
- **SQL injection:** a search box that passes text to the database, a cracked staff password and stolen customer records.
- **Web shell:** an upload form that accepts programs, a password left in a file and a way back in.
- **Ransomware:** a stolen login, deleted backups and encrypted shared files.
- **Phishing and stolen sign-in:** a fake login page, a flood of phone approval requests and copied customer mail.
- **Leaked cloud key:** a key left in public code, a hidden second account and copied customer files.
- **Denial of service:** thousands of hijacked devices that try to keep an online shop closed.

## Run it

You need Python 3.13 and [uv](https://docs.astral.sh/uv/).

```
uv run main.py
```

Your browser opens at http://127.0.0.1:8470. Use `--port` to pick another port, or `--no-browser` to start only the server.

Each attack has its own odds, and no two runs start quite alike: a password may be harder to crack, or the attacker may have fewer spare addresses.

The attacker works alone until one of its moves sets off an alert, because a real defender has no reason to look before then. So the head start depends on the attack:

| Attack                 | Moves nobody notices                                                      | What sets off the alert |
|------------------------|---------------------------------------------------------------------------|-------------------------|
| SSH password guessing  | Scanning for open services                                                | Many failed logins |
| SQL injection          | Trying an odd search                                                      | A search that contains database commands or takes far too long |
| Web shell              | Finding the upload form and uploading the program                         | The website's own account runs a command |
| Ransomware             | Signing in with the stolen password, looking around, sometimes adding a key | A new program on the server, or a change to the backups |
| Phishing               | Making the fake login page                                                | Staff report the email |
| Leaked cloud key       | Finding the key in public code                                            | The key is used from an unknown address |
| Denial of service      | Renting devices, sometimes looking for a slow page                        | The flood itself |

The defender is told what the alert was, but not how long the attacker had been at work. A move that only wastes the attacker's time also brings the defender in.

### Where the newer odds come from

The odds of the last three attacks follow published figures. These are the shares of games the attacker wins when the built-in rules play both sides, over 3,000 games each:

| Attack            | Attacker wins | Based on |
|-------------------|---------------|----------|
| Denial of service | 24%           | A [Kaspersky survey](https://media.kasperskydaily.com/wp-content/uploads/sites/92/2019/02/19082456/IT_Risks_Survey_Report_Threat_of_DDoS_Attacks.pdf) of companies: 24% of attacks made a service completely unavailable |
| Leaked cloud key  | 44%           | Our estimate of 43%: 59% of leaked test keys were used ([Clutch Security's test](https://www.clutch.security/blog/the-day-we-unveiled-the-secret-rotation-illusion), as [reported here](https://galacticnaut.substack.com/p/gone-in-60-seconds-your-api-keys-in-flight)), and 73% of cloud incidents went after data ([Google](https://services.google.com/fh/files/misc/cloud_threat_horizons_report_h12026.pdf)) |
| Phishing          | 39%           | Real rates for each step, listed below. No published figure covers a whole campaign |

In phishing, each step has its own chance:

- 1.57% of the people who get the email type their password ([Pistachio](https://www.helpnetsecurity.com/2026/09/11/pistachio-employee-phishing-risk-report/)).
- 20% report the email ([Verizon](https://www.verizon.com/business/resources/reports/2024-dbir-data-breach-investigations-report.pdf)).
- 73% of accounts have a second factor ([Okta](https://www.okta.com/newsroom/articles/secure-sign-in-trends-report-2026/)).
- 5% of approval floods end with a tap on Approve ([Cisco](https://blog.talosintelligence.com/how-are-attackers-trying-to-bypass-mfa/)).

Real odds depend on who is attacked. Denial of service by political groups, for example, disrupts far less: ENISA counted
[2% of hacktivist incidents](https://www.enisa.europa.eu/news/etl-2025-eu-consistently-targeted-by-diverse-yet-convergent-threat-groups).
How fast each side acts, and how often a cloud provider restricts a leaked key by itself, are estimates.

## A new scenario each time

With **New each time** on the start screen, every run of an attack gets another organization, story, names, addresses and passwords. It also gets two
obstacles that the standard scenario does not have, such as an upload scanner or a limit on requests, and sometimes an extra protection. Each obstacle
has a weakness that the attacker can use and the defender can fix. **Standard** always plays the original scenario.

If you choose an AI service for **New scenarios** in AI settings, it invents the organization, story and names, and picks the obstacles from the app's
list. It never writes commands or rules, and the app checks its answer. Without a service, or if the service fails, the app combines a prepared setting with random obstacles.

Before a new scenario starts, the app plays it hundreds of times with the built-in rules. Extra obstacles slow the attacker down, so the defender may look at the alert a few moves late. The app adjusts how often that happens until the odds are close to
that attack's usual ones. Mixes that cannot be made fair are left out. This usually takes a few seconds.

On the results page, **Play again** repeats the same scenario and **Play a new scenario** makes another one.

## Build your own scenario

Open **Your scenarios** and select **Create a scenario**. Choose an attack, name the organization, write its story, and rename the server, accounts, files and
people if you like. Then turn on the obstacles and protections you want. The app offers only what it can simulate for that attack, so you cannot add new
weaknesses or commands.

**Use an example** fills in everything but the obstacles. With an AI service for **New scenarios**, **Fill in with AI** writes a scenario from a short description. That is
one request to the service.

**How hard it is** shows how often each side wins when the built-in rules play both. A lopsided mix gets a warning, but you can still play it. Only a mix that
leaves the attacker nothing to try is blocked.

To play it, choose **My own** under **Scenario** on the start screen. **Download** saves a scenario as a file, and **Open a scenario file** adds one that somebody sent you.
The app checks a file before it saves it, and a file cannot contain commands. Your scenarios are in the `scenarios` folder beside the app's own settings, which is
`%LOCALAPPDATA%\AttackStack` on Windows.

## Watch, or play a side

Pick one under **How to play** on the start screen:

- **Automatic:** agents play both sides. Select **Next turn** for each move, or **Auto-play** to let it run by itself.
- **Multiple choice:** you play the attacker or the defender and pick each move from three to five. At least one is weaker than the rest. The app fills in the command.
- **Manual:** you play a side by typing commands. The app reads what a command would do, so `passwd -l deploy` and `usermod -L deploy` both lock the account. A command that
  does nothing here does not use up your turn. You can ask for a hint.

When you play a side, an agent plays the other one. Its moves stay secret until the run ends, unless you choose **Shown** on the start screen.
When you defend, everything the attacker did before you start counts as one secret turn until the run ends. You always get at least two moves.
The results compare your moves with stronger ones.

## Let AI agents play

Without any setup, built-in rules play both sides. To use AI agents, open **AI settings** in the app and add a service:

- OpenAI
- Azure OpenAI
- Claude
- Ollama, on this computer or your network
- Any other service that is compatible with the OpenAI API, such as LM Studio or vLLM

You can give the attacker, the defender, the explanations and new scenarios a different service each. **Test** makes one real move and one real explanation. Hosted services charge for this,
for each turn and for each new scenario.

Azure is asked through its Responses API, with reply storage turned off. If your Azure model does not offer that API, add it as a service that is compatible with the OpenAI
API, with an address ending in `/openai/v1`.

What you enter in the app is remembered. Keys go to your computer's credential store.

### Load the settings from a file

Copy `ai-settings.example.toml` to `ai-settings.toml` and fill it in. Attack Stack reads it each time it starts, and Git ignores that file. The Windows app has no project
folder, so there the file goes in `%LOCALAPPDATA%\AttackStack`.

Keep the key itself out of that file. Put it in a file called `.env` in the same folder, which Git also ignores:

```
OPENAI_API_KEY=your-key
```

Then write only the name in `ai-settings.toml`: `key_env = "OPENAI_API_KEY"`. An environment variable with that name works too, and is used first if both are set.

In `[players]`, a part that you leave out goes to the first service in the file. That includes `scenarios`. Write `"rules"` to do it without AI.

If a service stops answering during a run, the built-in rules take that turn and the screen says so.

Some services have safety checks that can block attacker turns, even though everything here is simulated.
The screen then shows the service's error code, and the built-in rules play that side for the rest of the
run, because repeated blocks can get an account limited. The other side keeps its AI. You can apply to the service for approved access, or give
the attacker a different service or the built-in rules.

## Build the Windows app

On a Windows PC with uv, [Node.js](https://nodejs.org) and [Rust](https://rustup.rs):

```
uv run desktop/build.py
```

The installer appears in `desktop/src-tauri/target/release/bundle/nsis`.

The installer is not signed, so Windows SmartScreen shows a warning the first time.

## How it works

| Folder                  | What it does                                                  |
|-------------------------|---------------------------------------------------------------|
| `attackstack/engine`    | The simulated machines, the turn loop and the built-in rules  |
| `attackstack/scenarios` | One file for each attack: its moves, commands and lessons     |
| `attackstack/variations` | One file for each attack: its extra obstacles and settings   |
| `attackstack/ai`        | AI connections, the two agents, the explanations and new scenarios |
| `attackstack/server`    | The local web server                                          |
| `attackstack/web`       | The pages. Shared colors, type and spacing are in `theme.css` |
| `desktop`               | The Windows app and its installer                             |

The engine decides what is possible and what happens. An agent only picks one of the possible
moves and says why, so it cannot invent a command or a result. Each agent sees only its own
machine. For each move it reads a `guide`, which says what the move can and cannot do without giving
away how it will turn out.

To add an attack, write a new file in `attackstack/scenarios` and list it in that folder's
`__init__.py`. The agents, both ways to play and the tests then cover it. Each move has a `guide`
for the agents to read before choosing, and a `lesson` for afterwards. It also lists what a person can
type for it (`typed`, described in `engine/shell.py`). A few weak ideas (`decoy`) are offered only to
people.

These settings shape an attack's odds:

- **`weight`** on each move is how strongly the built-in rules prefer it. AI agents never see it.
- **`alert`** on an attacker's move is what the defender's monitoring reports. The first one ends the head start. Leave it out for a quiet move.
- **`delays`** is how often the attacker gets 0, 1, 2 and so on more moves before somebody looks at the alert. Leave it out for none.
- **`fair_delay`** is the longest delay when a person defends, and **`spare_delay`** is how much longer it may last in new scenarios.

The tests check that built-in attackers win between 25% and 57% of runs, and that a person who defends
always gets two moves. For that second check, add the new attack's shortest route to `QUICKEST` in
`tests/test_scenarios.py`. If chance alone can stop the attack, set those facts in `LUCKY_WORLD` there too. If the odds follow
published figures, put their range in `REAL_LIFE_ODDS` and the source in this file.

To give an attack new scenarios, add a file in `attackstack/variations` and list it in that folder's `__init__.py`. It holds:

- **`obstacles`**: what blocks which moves, how the attacker gets around it, and how the defender fixes it.
- **`guardrails`**: protections that are on from the start. `not_with` lists obstacles that would make the mix unfair, and `never_with` lists protections that would leave no attack to play.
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
