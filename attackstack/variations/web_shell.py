"""New scenarios for the web shell attack."""

from __future__ import annotations

import random
import re
from collections.abc import Mapping
from dataclasses import replace

from ..engine.scenario import Result, Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..scenarios.web_shell import (
    FILE_PASSWORDS,
    FIRST,
    ROOT,
    SEARCH_SITE,
    SECOND,
    SITE,
    TARGET,
    UNIX_SHELL,
    CareersWorld,
    _blocked,
    _run_line,
    _through,
)
from .kit import Setting, Variation, Word, a_count, a_password, an_address

HIDE = Technique("T1027", "Obfuscated Files or Information", "Defense Evasion")
SMALL_PIECES = Technique("T1030", "Data Transfer Size Limits", "Exfiltration")


def _reaches_form(w: CareersWorld, move: str) -> bool:
    return w.reachable(w.address) and w.form_open and w.any_file_type


def _reaches_file(w: CareersWorld, move: str) -> bool:
    path = {"start_shell": FIRST, "return_second": SECOND}.get(move, w.using or FIRST)
    works = w.second_file if path == SECOND else w.first_file and w.uploads_run
    return w.reachable(w.address) and works


def _from_outside(w: CareersWorld, text: str) -> tuple[str, Result | None]:
    return text, _blocked(w, text)


def _through_file(stage: str):
    def send(w: CareersWorld, command: str) -> tuple[str, Result | None]:
        path = w.using or FIRST
        return _run_line(path, command), _through(w, path, command, stage)

    return send


def _log_command(w: CareersWorld, command: str, stage: str) -> None:
    _through(w, w.using or FIRST, command, stage)


def _ask_for_function(w: CareersWorld, data: str) -> tuple[str, Result | None]:
    """This only asks PHP a question, so no shell starts."""
    path = w.using or (FIRST if w.uploaded else SECOND)
    text = f'curl -s {SITE}/{path} -d "{data}"'
    if failed := _blocked(w, text):
        return text, failed
    if not _reaches_file(w, "return_second" if path == SECOND else "start_shell"):
        failed = _through(w, path, "id", "run")
        shown = [replace(command, text=text) for command in failed.commands]
        return text, replace(failed, commands=shown)
    w.write_log("web", "run", f'"POST /{path} HTTP/1.1" 200')
    return text, None


def _use_old_password(w: CareersWorld) -> None:
    w.password = w.database_password


def _refused_upload(w: CareersWorld) -> None:
    w.write_log("web", "upload", '"POST /careers/apply HTTP/1.1" 403 file=cv.php')


def _refused_function(w: CareersWorld) -> None:
    path = w.using or (FIRST if w.uploaded else SECOND)
    w.write_log("web", "run", f'"POST /{path} HTTP/1.1" 200')


def _nothing_uploaded(w: CareersWorld) -> bool:
    return not (w.first_file or w.second_file)


OBSTACLES = (
    Obstacle(
        id="upload_scanner",
        label="Malware scanner for uploads",
        stage="Beat scanner",
        idea="A malware scanner checks each uploaded file, but it recognizes only programs it has seen before.",
        blocks=("upload_shell",),
        error="Upload refused: this file contains malware.",
        refusal="A malware scanner recognized the program and refused it.",
        alert="The malware scanner refused a file that was sent through the upload form.",
        applies=_reaches_form,
        ready=lambda w: w.can_connect() and w.form_found and not (w.form_closed or w.type_refused),
        seals=_nothing_uploaded,
        send=_from_outside,
        trace=_refused_upload,
        technique=HIDE,
        weakness="Scanner knows only old malware",
        detail="The upload scanner compares files with a list of known programs, so a rewritten one gets past it.",
        met="A malware scanner refuses your program.",
        passed="The malware scanner does not recognize your rewritten program.",
        given_up="The malware scanner now refuses every program, known or not.",
        fixed="The scanner refuses every program, known or not.",
        around=Action(
            id="rewrite_program",
            title="Rewrite the program to fool the scanner",
            command=f'./rewrite cv.php && curl -s -F "cv=@cv.php" {SITE}/scan-test',
            output="cv.php rewritten (simulated)\nNo malware found.",
            summary="Written differently, the same program no longer looks familiar to the scanner.",
            typed=("rewrite *",),
            seconds=180,
            why="The scanner looks for programs it already knows. Mine can look different and do the same.",
            next_step="Upload the rewritten program.",
            guide=(
                "Changes how the program is written, but not what it does, so a scanner that compares files with a list "
                "may miss it. It does not help if the scanner refuses every program."
            ),
            lesson="A scanner that works from a list finds only what is on the list. A small rewrite makes known malware look new.",
            prevention="Judge files by what they can do, and never let an upload folder run programs.",
        ),
        fix=Action(
            id="tighten_scanner",
            title="Make the scanner refuse every program",
            command="sudo sed -i 's/^BlockScripts .*/BlockScripts yes/' /etc/upload-scanner.conf",
            output="",
            summary="The upload scanner now refuses anything that can run, whether it knows the program or not.",
            typed=("sed|echo|printf|tee ~*blockscripts*", "freshclam"),
            seconds=120,
            weight=3,
            why="A list of known malware will always be out of date. No visitor needs to send a program.",
            next_step="Remove what already got through.",
            guide=(
                "Makes the upload scanner refuse every program instead of only known ones. A program that is already on the "
                "server keeps working."
            ),
            lesson="The scanner no longer has to recognize a program to refuse it, so rewriting it does not help.",
            prevention="Prefer rules that name what is allowed over lists of what is forbidden.",
        ),
    ),
    Obstacle(
        id="shared_code",
        label="Invitation code for uploads",
        stage="Find code",
        idea="The upload form asks for an invitation code, but everyone gets the same code and it is printed in a public document.",
        blocks=("upload_shell",),
        error="Enter the code from your invitation letter.",
        refusal="The form takes a file only from people with an invitation code.",
        applies=_reaches_form,
        ready=lambda w: w.can_connect() and w.form_found and not (w.form_closed or w.type_refused),
        seals=_nothing_uploaded,
        send=_from_outside,
        trace=_refused_upload,
        technique=SEARCH_SITE,
        weakness="One invitation code for everyone",
        detail="Every visitor gets the same upload code, and a public document shows it.",
        met="The form asks for an invitation code.",
        passed="You know the invitation code: WELCOME-7.",
        given_up="The shared invitation code no longer works.",
        fixed="Each visitor now gets a separate invitation code.",
        around=Action(
            id="find_code",
            title="Look for the code in public documents",
            command=f"curl -s {SITE}/downloads/guide.txt | grep -i code",
            output="Your invitation code is WELCOME-7. It is the same for everyone.",
            summary="A guide on the website prints the invitation code that everyone uses.",
            typed=(f"curl|wget *{TARGET}/downloads*",),
            seconds=120,
            why="A code that everyone needs is probably written down where everyone can read it.",
            next_step="Upload the program with the code.",
            guide="Searches the website's own documents for the invitation code. It looks like an ordinary visit.",
            lesson="A secret that is shared with every visitor is not a secret. One public copy is enough.",
            prevention="Give each person their own code, make it work once and never publish it.",
        ),
        fix=Action(
            id="personal_codes",
            title="Give each visitor their own code",
            command="sudo php /srv/ops/personal-codes.php --cancel-shared",
            output="Shared code cancelled. 212 personal codes sent.",
            summary="The shared code no longer works. Every visitor has a code that works once.",
            typed=("php *personal-codes*",),
            seconds=120,
            weight=2.5,
            why="Our upload code is printed in a public guide, so it keeps nobody out.",
            next_step="Remove what was already uploaded.",
            guide=(
                "Cancels the code that everyone shares and sends personal ones, so a stranger cannot upload again. It does not "
                "remove programs that are already on the server."
            ),
            lesson="A personal code that works once can be traced and cancelled. A shared one cannot.",
            prevention="Change shared codes on a schedule, or do away with them.",
        ),
    ),
    Obstacle(
        id="function_list",
        label="Blocked system functions",
        stage="Find function",
        idea="The web server forbids the usual ways to start commands from the website, but the list of forbidden functions is incomplete.",
        blocks=("start_shell", "read_config", "hide_second", "return_second", "steal_records"),
        error="Warning: system() has been disabled for security reasons",
        refusal="The server opened the file, but the usual way to start a command is switched off.",
        alert="The server's monitor saw the website's own account try to run a command, which it normally never does.",
        applies=_reaches_file,
        ready=lambda w: w.can_connect() and ((w.uploaded and not w.programs_refused) or (w.planted and not w.planted_gone)),
        seals=lambda w: True,
        send=_ask_for_function,
        trace=_refused_function,
        technique=UNIX_SHELL,
        weakness="Incomplete list of blocked functions",
        detail="PHP blocks the best-known functions that start commands, but one was forgotten.",
        met="The website may not use the usual function to start commands.",
        passed="One function that starts commands was forgotten, and your program uses it.",
        given_up="The website can no longer start commands in any way.",
        fixed="The website can no longer start commands.",
        around=Action(
            id="find_function",
            title="Find a function that was forgotten",
            command="list=functions",
            output="still allowed: 1 of 6 (simulated)",
            summary="One function that can start commands is missing from the list, so the attacker's program can use it.",
            typed=(f"curl|wget *{TARGET}/*.php* *list=*",),
            seconds=120,
            why="Someone made a list of what is forbidden. Lists like that often miss something.",
            next_step="Run a command with the function they forgot.",
            guide=(
                "Asks the uploaded program which functions still work. It helps only if the list of blocked functions is "
                "incomplete, and it shows in the website log like any other request to that file."
            ),
            lesson="PHP has several functions that start commands. Blocking most is not enough, because an attacker needs only one.",
            prevention="Block all functions that start programs, and test the setting.",
        ),
        fix=Action(
            id="block_functions",
            title="Stop the website from starting commands",
            command="echo 'disable_functions = ALL_COMMAND_FUNCTIONS' | sudo tee /etc/php/8.3/fpm/conf.d/90-functions.ini",
            output="disable_functions = ALL_COMMAND_FUNCTIONS",
            summary="No PHP function on this server can start a command now, so the attacker's files are useless.",
            typed=("echo|printf|sed|tee ~*disable_functions*",),
            seconds=120,
            weight=3,
            why="This website never needs to start a command, so nothing should be able to.",
            next_step="Delete the files they left.",
            guide=(
                "Blocks every function that starts commands. Any web shell stops working, wherever it is hidden. It does not "
                "remove files or change a password that was already read."
            ),
            lesson="With all of these functions blocked, a web shell is just a file that prints an error.",
            prevention="Put this setting in the standard setup of every web server.",
        ),
    ),
    Obstacle(
        id="old_settings",
        label="No password in the settings file",
        stage="Find old copy",
        idea="The database password was moved out of the settings file, but an old copy of that file was left behind.",
        blocks=("read_config",),
        error="$db_password = getenv('DB_PASSWORD');  // moved out of this file",
        refusal="The settings file no longer holds the password.",
        applies=lambda w, move: _reaches_file(w, move) and w.config_readable,
        ready=lambda w: w.can_connect() and w.using is not None,
        send=_through_file("config"),
        trace=lambda w: _log_command(w, f"cat {ROOT}/config.php", "config"),
        gain=_use_old_password,
        technique=FILE_PASSWORDS,
        weakness="Old settings file left behind",
        detail="A copy of the website's settings from before a clean-up still holds the database password.",
        met="The settings file no longer holds the database password.",
        passed="You found an old copy of the settings, with the password in it.",
        given_up="The old copy of the settings is gone.",
        fixed="The old copy of the settings is deleted.",
        around=Action(
            id="find_old_settings",
            title="Look for an old copy of the settings",
            command=f"grep -rh db_password {ROOT}/old",
            output="$db_password = '********';  // config.php.bak (simulated)",
            summary="Someone kept a copy of the old settings file, and the password in it still works.",
            typed=(f"curl|wget *{TARGET}/*.php* *c=*grep*", f"curl|wget *{TARGET}/*.php* *c=*old*"),
            seconds=90,
            why="They cleaned up the settings file. People often keep a copy of the old one, just in case.",
            next_step="Use the password to copy the records.",
            guide=(
                "Searches the website's folders for an older settings file that still holds the database password. It finds "
                "nothing if old copies were cleaned up."
            ),
            lesson="Moving a password out of a file does not help while an old copy of the file is still there.",
            prevention="Change a password whenever you move it, and delete old copies.",
        ),
        fix=Action(
            id="delete_old_settings",
            title="Delete the old settings file",
            command=f"sudo rm -r {ROOT}/old",
            output="",
            summary="The old settings are gone. A password that was already read still works until it is changed.",
            typed=("rm|mv|shred|unlink *careers/old*",),
            seconds=30,
            weight=3,
            why="Nobody needs this old copy, and it holds our database password.",
            next_step="Change the password too.",
            guide="Removes an old copy of the settings that holds the database password. If it was already read, change the password too.",
            lesson="With the old copy gone, there is no file left that gives the password away.",
            prevention="Search for passwords in old files regularly. There are tools that do it for you.",
        ),
    ),
    Obstacle(
        id="export_limit",
        label="Export limit",
        stage="Beat limit",
        idea="The database refuses to hand out many records at once, but it counts each request separately.",
        blocks=("steal_records",),
        error="mysqldump: Error 1226: more than 500 rows in one request",
        refusal="The database refuses to hand over so many records at once.",
        applies=lambda w, move: _reaches_file(w, move) and w.password == w.database_password and not w.records_encrypted,
        ready=lambda w: w.can_connect() and w.using is not None and w.password is not None,
        send=_through_file("steal"),
        trace=lambda w: _log_command(w, "mysqldump careers applicants", "steal"),
        technique=SMALL_PIECES,
        weakness="Export limit is easy to avoid",
        detail="The database limits the rows in one request, but not how many requests are made.",
        met="The database refuses more than 500 rows in one request.",
        passed="Many small requests get around the row limit.",
        given_up="The database now limits the rows for a whole day, so a full copy is out of reach.",
        fixed="The database limits how many rows can be read in a day.",
        around=Action(
            id="small_requests",
            title="Ask for the records in small pieces",
            command="for n in 1 2 3; do mysqldump --where 'part='$n careers applicants; done",
            output="part 1: 500 rows\npart 2: 500 rows\npart 3: 500 rows",
            summary="Each small request stays under the limit, and nothing counts them together.",
            typed=(f"curl|wget *{TARGET}/*.php* *--where*",),
            seconds=120,
            why="The limit is for one request. Nobody said how many requests I may make.",
            next_step="Let it run until I have every record.",
            guide=(
                "Tests whether many small requests get past the limit on one large request. It does not help if the database "
                "counts them together."
            ),
            lesson="A limit on each request only slows a thief down. They make more requests.",
            prevention="Count rows for each account over a whole day, and raise an alert when the number jumps.",
        ),
        fix=Action(
            id="daily_limit",
            title="Limit the rows for a whole day",
            command='sudo mysql -e "SET GLOBAL daily_row_limit = 2000"',
            output="Query OK",
            summary="The database now counts every row the website reads in a day, so a full copy is impossible.",
            typed=("mysql|mariadb ~*limit*",),
            seconds=120,
            weight=2.5,
            why="Our limit counts single requests, so a patient thief can still take everything.",
            next_step="Get the attacker off the server.",
            guide=(
                "Counts rows over a whole day, so nobody can copy the full table in pieces. It does not remove the attacker or "
                "close a way in."
            ),
            lesson="The website reads a few records at a time. A daily limit fits that and stops a full copy.",
            prevention="Set limits from what an application normally uses.",
        ),
    ),
)


def _files_locked(w: CareersWorld) -> None:
    w.site_writable = False


GUARDRAILS = (
    Guardrail(
        id="files_locked",
        label="Locked website files",
        not_with=("export_limit",),
        idea="The website cannot change its own program files, so hiding a second copy fails.",
        turn_on=_files_locked,
        closes="writable_site",
    ),
)


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    area, action, people, person = (words[k] for k in ("area", "action", "people", "person"))
    document, documents, file, kind = (words[k] for k in ("document", "documents", "file", "organization_kind"))
    folder, hidden = rng.choice((("theme", "footer-old"), ("layout", "header-old"), ("templates", "sidebar-old")))
    password = a_password(rng)
    file_type = "image" if re.search("photo|picture|image|scan|drawing", document.lower()) else "PDF"
    return {
        TARGET: an_address(rng),
        "careers": area,
        "apply": action,
        "applicants": people,
        "applicant": person,
        "job application": f"{person}'s record",
        "application form": "upload form",
        "delete applications": "delete records",
        "CV": document,
        "CVs": documents,
        "cv": file,
        "company": kind,
        "web02": words["server"],
        "-ucareers": f"-u{area}",
        "-pTulip-Anchor-19": f"-p{password}",
        "Tulip-Anchor-19": password,
        "PDF": file_type,
        "pdf": file_type.lower(),
        "theme": folder,
        "footer-old": hidden,
        "1,377 rows": f"{a_count(rng, 900, 9000)} rows",
        "WELCOME-7": f"{rng.choice(('START', 'HELLO', 'VISIT', 'GUEST'))}-{rng.randrange(10, 99)}",
    }


VARIATION = Variation(
    words=(
        Word(
            "organization_kind",
            "Kind of organization",
            "what kind of organization it is, such as clinic or insurer",
            "company",
            one_word=False,
        ),
        Word("server", "Server name", "the web server's host name", "web02"),
        Word(
            "area",
            "Part of the website",
            "the part of the website with the upload form. It is a page, a folder and a database, such as claims",
            "careers",
        ),
        Word("action", "What people do there", "the verb for sending something through that form, such as submit", "apply"),
        Word(
            "people",
            "People at stake",
            "the people who use the form and whose records are at stake, in the plural, such as patients",
            "applicants",
        ),
        Word("person", "One person", "one of those people, such as patient", "applicant"),
        Word(
            "document",
            "Document they upload",
            "the document they are supposed to upload, in the singular, such as claim photo",
            "CV",
            one_word=False,
        ),
        Word("documents", "Document, in the plural", "the same document in the plural", "CVs", one_word=False),
        Word("file", "File name", "a short file name for that document, without an extension, such as claim", "cv"),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Fernhill Animal Clinic",
            "A family-run animal clinic lets owners send photos of a sick pet before a visit. Its small web server also holds the "
            "owners' addresses and payment details.",
            dict(organization_kind="clinic", server="paws1", area="visits", action="send", people="owners", person="owner",
                 document="pet photo", documents="pet photos", file="photo"),
        ),
        Setting(
            "Larkspur Mutual",
            "A regional insurer takes damage claims online after a stormy winter. Thousands of claimants have sent in their names, "
            "addresses and bank details.",
            dict(organization_kind="insurer", server="claims03", area="claims", action="submit", people="claimants",
                 person="claimant", document="damage report", documents="damage reports", file="report"),
        ),
        Setting(
            "Redwater College",
            "A small college asks students to hand in their coursework on a website that one lecturer built years ago. The same "
            "database holds grades and home addresses.",
            dict(organization_kind="college", server="campus2", area="coursework", action="submit", people="students",
                 person="student", document="essay", documents="essays", file="essay"),
        ),
        Setting(
            "Bright Harbor Housing",
            "A housing association lets tenants report repairs with a photo. Its database lists who lives where, and when they are "
            "usually at home.",
            dict(organization_kind="housing association", server="homes01", area="repairs", action="report", people="tenants",
                 person="tenant", document="repair photo", documents="repair photos", file="repair"),
        ),
    ),
)
