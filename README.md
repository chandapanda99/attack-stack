# Attack Stack

Attack Stack lets you watch a cyberattack unfold, or play one side of it. An attacker and a defender work against each other on two simulated machines. You see every
command they run, the weakness behind each attack, how the defender responds and how it ends.

It suits anyone who wants to understand attacks, from students preparing for a security exam to people who work in security.

Everything is simulated. The app never scans, attacks or changes a real system.

**On this page:** [Start the app](#start-the-app) · [Your first run](#your-first-run) · [The attacks](#the-attacks) · [Play a side](#play-a-side) ·
[Read the results](#read-the-results) · [Choose a scenario](#choose-a-scenario) · [Build your own scenario](#build-your-own-scenario) ·
[Use AI agents](#use-ai-agents) · [If something goes wrong](#if-something-goes-wrong)

## Start the app

### In your browser

1. Install [uv](https://docs.astral.sh/uv/). It also gets Python 3.13 if you do not have it.
2. In this folder, run:

   ```
   uv run main.py
   ```

Your browser opens at http://127.0.0.1:8470. To stop the app, press Ctrl+C in the terminal.

Add `--port 8500` to use another port, or `--no-browser` to start the app without opening a browser.

### As a Windows app

You can also build an installer, which gives you Attack Stack in its own window. On a Windows PC with uv, [Node.js](https://nodejs.org) and
[Rust](https://rustup.rs), run:

```
uv run desktop/build.py
```

The installer appears in `desktop/src-tauri/target/release/bundle/nsis`. It is not signed, so Windows SmartScreen shows a warning the first time.

## Your first run

You do not need an account, a key or any settings. Built-in rules play both sides until you add an AI service.

1. On the start screen, choose an **Attack**. SSH password guessing is a good first one.
2. Under **Scenario**, choose **Standard**.
3. Leave **How to play** on **Automatic**, so that you watch both sides.
4. Select **Start the attack**.
5. Select **Next result** to go to the next thing that happens.

Each move appears in the attacker's or the defender's terminal. Below the terminals you can read what happened, why it matters and how to prevent it.
Select any earlier move to read about it again. The row of stages at the top shows how far the attacker has got.

The attacker moves first and works alone until one of its moves sets off an alert. Only then does the defender start.
From then on, [both sides work at the same time](#when-both-sides-work-at-once).

To go faster:

- **Auto-play** plays the moves by itself, with a pause to read each one. **Pause** stops it.
- **Skip to the end** plays the rest at once. You can still look back at every move.

When the run is over, select **See the results**. A run is not saved, so reloading or closing the page ends it.

## The attacks

|                      Attack | What the attacker tries to do                                                              |
|----------------------------:|--------------------------------------------------------------------------------------------|
|       SSH password guessing | Guess a weak password, become administrator and copy a customer file                       |
|               SQL injection | Use a careless search box to reach the database and copy customer records                  |
|                   Web shell | Upload a program where a CV should go, control the web server and copy applicants' records |
|                  Ransomware | Log in with a stolen password, delete the backups and encrypt the shared files             |
| Phishing and stolen sign-in | Send staff to a fake login page, get past the second factor and copy customer mail         |
|            Leaked cloud key | Find a key in public code, make a hidden account and copy customer files                   |
|           Denial of service | Flood an online shop from thousands of hijacked devices to keep it closed                  |

No two runs go quite alike, even in the same scenario. A password may be harder to crack, for example, or the attacker may have fewer addresses to attack from.

### When both sides work at once

Every attack is a race, as a real incident would be. Each move takes time on a simulated clock: copying a mailbox takes about 7 minutes, for example, and
resetting a stolen account about 2. Whoever finishes first can cut the other off, so an attacker may get away with only part of what they came for.

- Nobody has to be looking when the alert goes off. The bar **Alert not seen yet** shows how long it takes, which is 6 minutes at most.
- The two rows of bars above the terminals show who is doing what, and when. A dashed bar is still running, and an amber edge marks a move that was cut off.
  Select a finished bar to read about that move.
- **Next result** moves the clock to the next thing that finishes.
- If you play a side, the clock stands still while you think. Each move shows about how long it takes, and the other side keeps working while you do it.
- The speed of an AI service never decides who wins. Only the simulated clock does.

## Play a side

Choose one of these under **How to play**:

- **Automatic:** you watch, and both sides play by themselves.
- **Multiple choice:** you pick each move from three to five, and the app types the command. At least one of them is weaker than the rest.
- **Manual:** you type the commands yourself.

For Multiple choice and Manual, also choose **Your side**: attacker or defender. The app plays the other side.

**The other side's moves** are secret until the run ends, as they would be in real life. Choose **Shown** if you would rather see them as they happen.

If you defend, you start when the first alert goes off. You are told what the alert was, but not how long the attacker has been at work.
You always have time to look around and act before the attacker can finish.

### Typing commands

- Type in your side's terminal and press Enter. The up arrow brings back earlier commands.
- There is often more than one right command. The app looks at what a command would do, so `passwd -l deploy` and `usermod -L deploy` both lock the account.
- A command that does nothing here takes no time.
- **Give me a hint** suggests what to do next. Select **Show me the command** if you want the exact command too.

## Read the results

A run ends in one of these ways:

|                                           Result | What it means                                                   |
|-------------------------------------------------:|-----------------------------------------------------------------|
|                  The defender stopped the attack | The attacker is out, and every weakness they used is fixed      |
|      The attacker is out, but a weakness remains | Another attacker could start the same way                       |
|              The attacker got what they came for | The defender did not close the path in time                     |
| The attacker was cut off, but some files got out | The copy was stopped halfway. Ransomware can leave files locked |
|                    The attacker can still get in | The run ended before either side won                            |

The results page also shows how long the attack went unnoticed, which weaknesses were used and fixed, and every move. Each attack links to its entry in
MITRE ATT&CK, a public catalog of attack techniques.

If you played a side, **Your choices** compares your moves with stronger ones. That is hindsight, so a weaker move may still have been a sensible one at the time.

From here you can:

- **Play again:** the same scenario once more.
- **Play a new scenario:** the same attack somewhere else.
- **Change the setup:** go back to the start screen.
- **Download the command history:** save every command as a text file.

## Choose a scenario

A scenario is the place where an attack happens: the organization, its story, and the names of its servers, accounts and files. Choose one under **Scenario**:

- **New each time:** another organization in every run, with two extra obstacles in the attacker's way and sometimes an extra protection. An obstacle might be an upload
  scanner or a limit on requests. Each has a weakness that the attacker can use and the defender can fix.
- **Standard:** always the original scenario. It is the simplest, so start here.
- **My own:** a scenario that you built or were given.

A new scenario usually takes a few seconds, because the app first plays it hundreds of times to check that both sides have a fair chance.

## Build your own scenario

1. Open **Your scenarios** and select **Create a scenario**.
2. Choose the attack.
3. Name the organization and write its story, or select **Use an example** to fill in everything but the obstacles. Make up the name, so that no real organization is involved.
4. Rename the servers, accounts, files and people if you like.
5. Turn on the obstacles and protections you want.
6. Check **How hard it is**. It shows how often each side wins when the built-in rules play both. You can still play a one-sided scenario.
7. Select **Save and set up a run**.

You choose from what the app can simulate for that attack, so you cannot add new weaknesses or commands.

**To share a scenario**, select **Download** beside it and send the file. **To use one that somebody sent you**, select **Open a scenario file**. The app checks the file
first, and a scenario file cannot contain commands.

Your scenarios are saved on your computer. On Windows they are in `%LOCALAPPDATA%\AttackStack\scenarios`.

## Use AI agents

AI is optional. With an AI service, agents choose the moves and say why, and explanations are written for each turn. An agent only picks from the moves
that are possible, so it cannot invent a command or a result.

### Add a service

1. Open **AI settings** and select **Add an AI service**.
2. Choose the service, then fill in the model and, if it asks for them, the address and key:
    - OpenAI
    - Azure OpenAI
    - Claude
    - Ollama, on this computer or your network
    - Another service that is compatible with the OpenAI API, such as LM Studio or vLLM
3. Select **Test** to check that it works. This makes one real move and one real explanation.
4. Under **Who plays each part**, choose a service or the built-in rules for each of these: **Attacker**, **Defender**, **Explanations** and **New scenarios**.

The first service you add takes all four parts, so change any that you want the built-in rules to keep.

**Hosted services charge for this.** Every move an agent makes, every explanation it writes and every new scenario uses the service. So does each test.

Keys you enter in the app go to your computer's credential store.

### What else AI changes

- **Explanations**, on the start screen and during a run, sets who AI explanations are written for. **Learning** uses everyday words, and **Professional** is brief and uses
  standard security terms. The built-in explanations are the same for both.
- With a service for **New scenarios**, it invents the organization, story and names, and picks the obstacles from the app's list. When you build your own
  scenario, **Fill in with AI** writes one from a short description.

### Load the settings from a file

Use a file if you want the same settings each time the app starts, or want to set how hard a model thinks (`reasoning_effort`).

1. Copy `ai-settings.example.toml` to `ai-settings.toml` and fill it in. The comments in it explain each line.
2. Put your key in a file called `.env` in the same folder:

   ```
   OPENAI_API_KEY=your-key
   ```

3. In `ai-settings.toml`, write only the name of the key: `key_env = "OPENAI_API_KEY"`.
4. Restart Attack Stack.

Git ignores both files, so your key is not shared with the code. An environment variable with the same name works too, and is used first if both are set.

In `[players]`, write `"rules"` for a part that the built-in rules should play. A part you leave out goes to the first service in the file, and that
includes `scenarios`.

The installed Windows app has no project folder, so put both files in `%LOCALAPPDATA%\AttackStack` instead.

While you use a file, a change to **Who plays each part** in the app lasts only until you close it.

## If something goes wrong

- **The port is already in use.** Start the app on another one, such as `uv run main.py --port 8471`.
- **An AI service stops answering.** The built-in rules take that turn, and the screen says so.
- **An AI service blocks the attacker.** Some services have safety checks that refuse attacker moves, even in a simulation. The screen shows the service's
  error code, and the built-in rules play that side for the rest of the run, because repeated blocks can get an account limited. The other side keeps its AI.
  You can ask the service for approved access, or give the attacker another service or the built-in rules.
- **Azure does not work with your model.** Attack Stack uses Azure's Responses API, with reply storage turned off. If your model does not offer that API,
  add it as **Another OpenAI-compatible service**, with an address that ends in `/openai/v1`.
- **The app says that your settings file has a mistake.** Open **AI settings** to see what to fix, then restart the app.

## For developers

[How Attack Stack works](docs/development.md) covers the code, the odds and the figures behind them, how to add attacks and scenarios, and the tests.
