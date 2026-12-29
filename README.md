# Attack Stack

Attack Stack plays out a cyberattack between two simulated machines. An attacker and a defender take turns, though the attacker may get a head start. You see every command,
the weakness each attack uses, how the defender responds, and how it ends.

Both machines are simulated. The app never scans, attacks or changes a real system.

There are four attacks:

- **SSH password guessing:** a weak login, an unsafe administrator rule, a planted key and a stolen customer file.
- **SQL injection:** a search box that passes text to the database, a cracked staff password and stolen customer records.
- **Web shell:** an upload form that accepts programs, a password left in a file and a way back in.
- **Ransomware:** a stolen login, deleted backups and encrypted shared files.

## Run it

You need Python 3.13 and [uv](https://docs.astral.sh/uv/).

```
uv run main.py
```

Your browser opens at http://127.0.0.1:8470. Use `--port` to pick another port, or `--no-browser` to start only the server.

Each attack has its own odds, and no two runs start quite alike: a password may be harder to crack, or the attacker may have fewer spare addresses.

The attacker often gets a head start of up to four extra moves, because real intruders are rarely noticed at once. An agent that defends is never told how long it was.

## Watch, or play a side

Pick one under **How to play** on the start screen:

- **Automatic:** agents play both sides. Select **Next turn** for each move, or **Auto-play** to let it run by itself.
- **Multiple choice:** you play the attacker or the defender and pick each move from three to five. At least one is weaker than the rest. The app fills in the command.
- **Manual:** you play a side by typing commands. The app reads what a command would do, so `passwd -l deploy` and `usermod -L deploy` both lock the account. A command that
  does nothing here does not use up your turn. You can ask for a hint.

When you play a side, an agent plays the other one. Its moves stay secret until the run ends, unless you choose **Shown** on the start screen.
When you defend, a head start counts as one secret turn until the run ends, and it is short enough to leave you at least two moves.
The results compare your moves with stronger ones.

## Let AI agents play

Without any setup, built-in rules play both sides. To use AI agents, open **AI settings** in the app and add a service:

- OpenAI
- Azure OpenAI
- Claude
- Ollama, on this computer or your network
- Any other service that is compatible with the OpenAI API, such as LM Studio or vLLM

You can give the attacker, the defender and the explanations a different service each. **Test** makes one real move and one real explanation. Hosted services charge for this
and for each turn.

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
| `attackstack/ai`        | AI connections, the two agents and the explanations           |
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

Three settings shape an attack's odds:

- **`weight`** on each move is how strongly the built-in rules prefer it. AI agents never see it.
- **`head_starts`** is how often the attacker gets 0, 1, 2 and so on extra opening moves. Leave it out for none.
- **`fair_head_start`** is the longest head start when a person defends.

The tests check that built-in attackers win between 25% and 57% of runs, and that a person who defends
always gets two moves. For that second check, add the new attack's shortest route to `QUICKEST` in
`tests/test_scenarios.py`.

## Test it

```
uv run pytest
uv run ruff check
```
