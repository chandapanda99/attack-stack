"""Web shell: a program uploaded as a CV, a readable password, a second hidden file, stolen records."""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from ..engine.scenario import Command, Move, Result, Scenario, Stage, Technique, Vulnerability
from ..engine.world import Side
from .common import OFFICE, NetWorld, block_address, change_address, decoy, pick_addresses, show_log

TARGET = "198.51.100.40"
SITE = f"http://{TARGET}"
ROOT = "/var/www/careers"
FIRST = "uploads/cv.php"
SECOND = "theme/footer-old.php"
ADMIN = "admin@web02:~$"

SEARCH_SITE = Technique("T1594", "Search Victim-Owned Websites", "Reconnaissance")
EXPLOIT = Technique("T1190", "Exploit Public-Facing Application", "Initial Access")
WEB_SHELL = Technique("T1505.003", "Web Shell", "Persistence")
UNIX_SHELL = Technique("T1059.004", "Unix Shell", "Execution")
FILE_PASSWORDS = Technique("T1552.001", "Credentials In Files", "Credential Access")
DATABASES = Technique("T1213.006", "Databases", "Collection")
# In bytes, to carry on from where a copy was cut off.
DUMP_SIZE = 6_204_000_000


@dataclass
class CareersWorld(NetWorld):
    # The website
    form_open: bool = True
    any_file_type: bool = True
    uploads_run: bool = True
    config_readable: bool = True
    site_writable: bool = True
    records_encrypted: bool = False
    database_password: str = "Tulip-Anchor-19"
    # On a slow line the records do not come through in one go.
    slow_line: bool = False
    first_file: bool = False
    second_file: bool = False
    # What the attacker has learned. `using` is the file it sends commands through.
    form_found: bool = False
    form_closed: bool = False
    type_refused: bool = False
    uploaded: bool = False
    programs_refused: bool = False
    using: str | None = None
    password: str | None = None
    config_refused: bool = False
    planted: bool = False
    plant_refused: bool = False
    planted_gone: bool = False
    records_unreadable: bool = False
    # The attacker's files that the defender has found
    found_files: set[str] = field(default_factory=set)


def attacker_has_way_in(w: CareersWorld) -> bool:
    if not w.some_address_gets_in():
        return False
    can_upload = w.form_open and w.any_file_type
    return w.second_file or (w.uploads_run and (w.first_file or can_upload))


# Attacker


def _no_answer(w: CareersWorld) -> bool:
    return not w.reachable(w.address)


def _file_stopped(w: CareersWorld, path: str) -> bool:
    """Nothing can be run through this file."""
    works = w.second_file if path == SECOND else w.first_file and w.uploads_run
    return _no_answer(w) or not works


def _shell_stopped(w: CareersWorld) -> bool:
    return _file_stopped(w, w.using or FIRST)


def _start_copy(w: CareersWorld) -> None:
    """The records come through in pieces, and each piece leaves lines in the logs."""
    _through(w, w.using or FIRST, f"mysqldump -ucareers -p{w.password} careers applicants", "steal")


def _part_copied(w: CareersWorld, share: float) -> tuple[str, str]:
    w.keep_part(share)
    out = "curl: (18) transfer closed with outstanding read data remaining"
    return out, f"The attacker had {w.copied:.0%} of the records when the copy was cut off."


def _blocked(w: CareersWorld, command: str) -> Result | None:
    return w.connect(command, f"curl: (28) Failed to connect to {TARGET} port 80: Connection timed out")


def _run_line(path: str, command: str) -> str:
    return f'curl -s {SITE}/{path} -d "c={command}"'


def _through(w: CareersWorld, path: str, command: str, stage: str) -> Result | None:
    """Run a command through one of the attacker's files. None when it ran."""
    text = _run_line(path, command)
    if failed := _blocked(w, text):
        return failed
    exists = w.first_file if path == FIRST else w.second_file
    refused = path == FIRST and not w.uploads_run
    w.write_log("web", "run", f'"POST /{path} HTTP/1.1" {404 if not exists else 403 if refused else 200}')
    if exists and not refused:
        w.write_log("programs", stage, f"www-data sh -c {command}", address=False)
        return None
    w.using = None
    if path == SECOND:
        w.planted_gone = True
    elif exists:
        w.programs_refused = True
    else:
        w.uploaded = False
    if exists:
        return Result(False, [Command(text, "403 Forbidden")], "The upload folder no longer runs programs.")
    return Result(False, [Command(text, "404 Not Found")], "The attacker's file is gone.")


def _find_form(w: CareersWorld, rng: random.Random) -> Result:
    text = f"curl -s {SITE}/careers/apply"
    if failed := _blocked(w, text):
        return failed
    w.write_log("web", "probe", f'"GET /careers/apply HTTP/1.1" {200 if w.form_open else 401}')
    if not w.form_open:
        w.form_closed = True
        return Result(False, [Command(text, "401 Sign in to apply")], "The form now asks visitors to sign in first.")
    w.form_found = True
    out = '<form method="post" enctype="multipart/form-data">\n  Your CV <input type="file" name="cv">\n</form>'
    return Result(True, [Command(text, out)], "Anyone can send this website a file, without signing in.")


def _upload(w: CareersWorld, rng: random.Random) -> Result:
    text = f'curl -s -F "cv=@cv.php" {SITE}/careers/apply'
    if failed := _blocked(w, text):
        return failed
    status = 401 if not w.form_open else 200 if w.any_file_type else 415
    w.write_log("web", "upload", f'"POST /careers/apply HTTP/1.1" {status} file=cv.php')
    if not w.form_open:
        w.form_closed = True
        return Result(False, [Command(text, "401 Sign in to apply")], "The form now asks visitors to sign in first.")
    if not w.any_file_type:
        w.type_refused = True
        return Result(False, [Command(text, "Only PDF files are accepted.")], "The form now refuses anything that is not a PDF.")
    w.first_file = w.uploaded = True
    out = f"Thank you! Your CV was saved as /{FIRST}"
    return Result(True, [Command(text, out)], "The form accepted a program instead of a CV, and even said where it went.")


def _start(w: CareersWorld, rng: random.Random) -> Result:
    if failed := _through(w, FIRST, "id", "run"):
        return failed
    w.using = FIRST
    out = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
    summary = "The server ran the attacker's file. It will now run any command they send."
    return Result(True, [Command(_run_line(FIRST, "id"), out)], summary)


def _return(w: CareersWorld, rng: random.Random) -> Result:
    if failed := _through(w, SECOND, "id", "run"):
        return failed
    w.using = SECOND
    out = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
    return Result(True, [Command(_run_line(SECOND, "id"), out)], "The second file still works, so the attacker is back.")


def _read_config(w: CareersWorld, rng: random.Random) -> Result:
    path, command = w.using or FIRST, f"cat {ROOT}/config.php"
    if failed := _through(w, path, command, "config"):
        return failed
    text = _run_line(path, command)
    if not w.config_readable:
        w.config_refused = True
        out = "$db_password = getenv('CREDENTIALS_DIRECTORY');"
        return Result(False, [Command(text, out)], "The password is no longer kept in this file.")
    w.password = w.database_password
    out = f"$db_user = 'careers';\n$db_password = '{w.password}';"
    return Result(True, [Command(text, out)], "The database password was written in the website's settings file.")


def _plant(w: CareersWorld, rng: random.Random) -> Result:
    path, command = w.using or FIRST, f"cp {ROOT}/{FIRST} {ROOT}/{SECOND}"
    if failed := _through(w, path, command, "hide"):
        return failed
    text = _run_line(path, command)
    if not w.site_writable:
        w.plant_refused = True
        out = f"cp: cannot create regular file '{ROOT}/{SECOND}': Permission denied"
        return Result(False, [Command(text, out)], "The website can no longer change its own files.")
    w.second_file = w.planted = True
    w.planted_gone = False
    return Result(True, [Command(text)], "A copy now sits among the website's own files, under a harmless name.")


def _steal(w: CareersWorld, rng: random.Random) -> Result:
    path, command = w.using or FIRST, f"mysqldump -ucareers -p{w.password} careers applicants"
    if w.copied:
        command += f" | tail -c +{int(w.copied * DUMP_SIZE)}"
    if failed := _through(w, path, command, "steal"):
        return failed
    text = _run_line(path, command) + (" >> applicants.sql" if w.copied else " -o applicants.sql")
    if w.password != w.database_password:
        w.password = None
        out = "mysqldump: Got error: 1045: Access denied for user 'careers'@'localhost'"
        return Result(False, [Command(text, out)], "The database password has been changed.")
    if w.records_encrypted:
        w.records_unreadable = True
        out = "INSERT INTO applicants VALUES ('enc:v1:9fK2...','enc:v1:Qm81...')"
        return Result(False, [Command(text, out)], "The records are encrypted, so the copy is useless.")
    w.lost = True
    return Result(True, [Command(text, "100  6204M  applicants.sql")], "Every job application is now on the attacker's machine.")


def _can_upload_again(w: CareersWorld) -> bool:
    return not (w.form_closed or w.type_refused or w.programs_refused)


def _has_reason(w: CareersWorld) -> bool:
    if w.records_unreadable or (w.config_refused and w.password is None):
        return False
    first_works = w.uploaded and not w.programs_refused
    return first_works or _can_upload_again(w) or (w.planted and not w.planted_gone)


ATTACKER_MOVES = (
    Move(
        id="find_form",
        typed=(f"curl|wget *{TARGET}/careers/apply*",),
        side="attacker",
        title="Look for an upload form",
        seconds=60,
        stage="probe",
        technique=SEARCH_SITE,
        vulnerabilities=("open_form",),
        available=lambda w: w.can_connect() and not (w.form_found or w.form_closed),
        run=_find_form,
        stops=lambda w: _no_answer(w) or not w.form_open,
        weight=lambda w: 10,
        why="A careers page usually accepts files. That is a way to put something of mine on the server.",
        next_step="Try to upload a program instead of a CV.",
        guide="Checks whether the careers page lets a visitor send a file. It looks like an ordinary visit.",
        lesson="An upload form lets a stranger place a file on the server. Everything depends on what happens to that file.",
        prevention="Ask people to sign in before they can upload, so uploads can be traced and limited.",
    ),
    Move(
        id="upload_shell",
        typed=("curl|wget *@*.php* *careers/apply*",),
        side="attacker",
        title="Upload a program as a CV",
        seconds=90,
        stage="upload",
        technique=EXPLOIT,
        vulnerabilities=("any_type",),
        available=lambda w: w.can_connect() and w.form_found and not w.uploaded and w.using is None and _can_upload_again(w),
        run=_upload,
        stops=lambda w: _no_answer(w) or not (w.form_open and w.any_file_type),
        weight=lambda w: 9,
        why="The form asks for a CV, but it may not check what it gets.",
        next_step="Open the file and see whether the server runs it.",
        guide=(
            "Sends a program through the form instead of a CV. It fails if the form checks the kind of file or asks "
            "visitors to sign in. The upload is logged."
        ),
        lesson=(
            "The attacker sends a small PHP program that runs whatever command it is given. "
            "This is called a web shell. The form took it because it never checks the kind of file."
        ),
        prevention="Accept only the file types you need, check the content, and store files under names you choose.",
    ),
    Move(
        id="start_shell",
        typed=(f"curl|wget *{TARGET}/{FIRST}* c=id|c=whoami|*c=id|*c=whoami",),
        side="attacker",
        alert="The server's monitor saw the website's own account run a command, which it normally never does.",
        title="Run a command through the file",
        seconds=30,
        stage="run",
        technique=WEB_SHELL,
        vulnerabilities=("runs_uploads",),
        available=lambda w: w.can_connect() and w.uploaded and w.using is None and not w.programs_refused,
        run=_start,
        stops=lambda w: _file_stopped(w, FIRST),
        weight=lambda w: 9,
        why="If the server treats my file as part of the website, it will run it for me.",
        next_step="Read the website's settings for a password.",
        guide=(
            "Asks for the uploaded file to see whether the server runs it. If it does, commands can be sent through "
            "it. It fails if the file is gone or the folder does not run programs."
        ),
        lesson=(
            "The web server runs any PHP file it is asked for, even one from the upload folder. "
            "The attacker can now use the server through ordinary web requests."
        ),
        prevention="Set the web server to never run programs from the upload folder.",
    ),
    Move(
        id="read_config",
        typed=(f"curl|wget *{TARGET}/*.php* *c=*config.php*",),
        side="attacker",
        title="Read the database password",
        seconds=90,
        stage="config",
        technique=FILE_PASSWORDS,
        vulnerabilities=("plain_password",),
        available=lambda w: w.can_connect() and w.using is not None and w.password is None and not w.config_refused,
        run=_read_config,
        stops=lambda w: _shell_stopped(w) or not w.config_readable,
        weight=lambda w: 7,
        why="The website has to know its database password, so it is probably written in a file.",
        next_step="Hide a second file, then copy the records.",
        guide="Looks in the website's settings for the database password, which is needed to copy the records.",
        lesson="The attacker acts as the website, so they can read every file the website can read, including its settings.",
        prevention="Keep passwords in a secret store instead of a file inside the website.",
    ),
    Move(
        id="hide_second",
        typed=(f"curl|wget *{TARGET}/*.php* *c=cp*",),
        side="attacker",
        title="Hide a second file",
        seconds=90,
        stage="hide",
        technique=WEB_SHELL,
        vulnerabilities=("writable_site",),
        available=lambda w: (
            w.can_connect() and w.using == FIRST and not w.plant_refused and (not w.planted or w.planted_gone)
        ),
        run=_plant,
        stops=lambda w: _shell_stopped(w) or not w.site_writable,
        weight=lambda w: 7,
        why="Someone may find the first file. A second one, with a dull name, will keep the door open.",
        next_step="Copy the applicants' records.",
        guide=(
            "Puts a copy outside the upload folder, as a way back if the first file is found. It takes time, is not "
            "needed to reach the records, and fails if the site's files are read-only."
        ),
        lesson="The copy sits outside the upload folder and looks like an old part of the site, so cleaning up uploads misses it.",
        prevention="Do not let the website write to its own program files, and check them for changes.",
    ),
    Move(
        id="return_second",
        typed=(f"curl|wget *{TARGET}/{SECOND}* *c=*",),
        side="attacker",
        title="Return through the second file",
        seconds=30,
        technique=WEB_SHELL,
        available=lambda w: w.can_connect() and w.planted and not w.planted_gone and w.using is None,
        run=_return,
        stops=lambda w: _file_stopped(w, SECOND),
        weight=lambda w: 10,
        why="They found my first file, but maybe not the copy.",
        next_step="Finish quickly, before they find this one too.",
        guide=(
            "Runs commands through the hidden copy instead. The copy does not depend on the upload folder, but it "
            "fails if the defender has found it."
        ),
        lesson="Deleting the file that was found is not enough. Attackers often leave more than one.",
        prevention="After a break-in, compare the whole site with a clean copy.",
    ),
    Move(
        id="steal_records",
        typed=(f"curl|wget *{TARGET}/*.php* *c=*mysqldump*",),
        side="attacker",
        title="Copy the applicants' records",
        seconds=480,
        stage="steal",
        technique=DATABASES,
        vulnerabilities=("plain_records",),
        available=lambda w: w.can_connect() and w.using is not None and w.password is not None and not w.records_unreadable,
        run=_steal,
        begins=_start_copy,
        stops=lambda w: _shell_stopped(w) or w.password != w.database_password or w.records_encrypted,
        part=_part_copied,
        size=lambda w: (1.5 if w.slow_line else 1) * w.left_to_copy,
        weight=lambda w: 20 if w.copied else 7 if w.planted or w.plant_refused else 4,
        why="I have the database password and a way to run commands. That is all I need.",
        next_step="Leave with the records.",
        guide=(
            "Copies the records with the database password, a piece at a time. A slow connection takes longer. It is cut "
            "off if the file in use is deleted or the password is changed, but what was copied by then is kept. It gains "
            "nothing if the records are encrypted."
        ),
        lesson="With the website's own password, the attacker asks the database for a full copy and downloads it.",
        prevention="Encrypt personal details, and delete applications you no longer need.",
    ),
    change_address(_has_reason),
)


# Defender


def _cmd(text: str, output: str = "") -> Command:
    return Command(text, output, ADMIN)


def _read_web_log(w: CareersWorld, rng: random.Random) -> Result:
    new = w.read_log("web")
    stages = {e.stage for e in new}
    if "upload" in stages and w.first_file:
        w.found_files.add(FIRST)
    if any(SECOND in e.text and e.text.endswith("200") for e in new) and w.second_file:
        w.found_files.add(SECOND)
        w.seen.add("hide")
    if "run" in stages:
        summary = "Someone keeps sending requests to a PHP file that is not part of the site."
    elif "upload" in stages:
        summary = "Someone sent a PHP program through the CV form."
    elif new:
        summary = "One visitor opened the application form with a command-line tool. Odd, but not an attack yet."
    else:
        summary = "Nothing unusual since you last looked."
    return Result(bool(new), [_cmd("sudo tail -n 20 /var/log/nginx/access.log", show_log(new))], summary)


def _check_uploads(w: CareersWorld, rng: random.Random) -> Result:
    if w.first_file:
        w.found_files.add(FIRST)
        w.seen.add("upload")
    out = f"{ROOT}/{FIRST}" if w.first_file else ""
    summary = (
        "There is a program among the CVs. No applicant should have sent that."
        if w.first_file
        else "The upload folder has no programs in it."
    )
    return Result(w.first_file, [_cmd(f"sudo find {ROOT}/uploads -name '*.php'", out)], summary)


def _read_programs(w: CareersWorld, rng: random.Random) -> Result:
    new = w.read_log("programs")
    if any(e.stage == "hide" for e in new) and w.second_file:
        w.found_files.add(SECOND)
    if new:
        w.seen.add("run")
    summary = "The website has been running shell commands. It never does that by itself." if new else "The website ran nothing unusual."
    return Result(bool(new), [_cmd("sudo journalctl _UID=33 -n 20", show_log(new))], summary)


def _compare_site(w: CareersWorld, rng: random.Random) -> Result:
    if w.second_file:
        w.found_files.add(SECOND)
        w.seen.add("hide")
    out = f"?? {SECOND}" if w.second_file else "nothing to commit, working tree clean"
    summary = (
        "One file does not belong to the site. It only looks like an old part of the theme."
        if w.second_file
        else "Outside the upload folder, every file matches the original."
    )
    return Result(w.second_file, [_cmd(f"sudo git -C {ROOT} status --short", out)], summary)


def _delete_first(w: CareersWorld, rng: random.Random) -> Result:
    w.first_file = False
    w.found_files.discard(FIRST)
    summary = "The uploaded program is gone." + (" The form would still accept another." if w.form_open and w.any_file_type else "")
    return Result(True, [_cmd(f"sudo rm {ROOT}/{FIRST}")], summary)


def _delete_second(w: CareersWorld, rng: random.Random) -> Result:
    w.second_file = False
    w.found_files.discard(SECOND)
    return Result(True, [_cmd(f"sudo rm {ROOT}/{SECOND}")], "The hidden copy is gone.")


def _no_programs(w: CareersWorld, rng: random.Random) -> Result:
    w.uploads_run = False
    rule = "location ^~ /uploads/ { default_type text/plain; }"
    return Result(
        True,
        [
            _cmd(f"echo '{rule}' | sudo tee /etc/nginx/snippets/uploads.conf", rule),
            _cmd("sudo systemctl reload nginx"),
        ],
        "The server no longer runs anything from the upload folder. Programs elsewhere on the site still run.",
    )


def _pdf_only(w: CareersWorld, rng: random.Random) -> Result:
    w.any_file_type = False
    return Result(
        True,
        [_cmd(f"sudo git -C {ROOT} merge fix/pdf-only", "Fast-forward\n apply.php | 6 +++++-")],
        "The form now accepts only real PDF files. Files that are already there stay there.",
    )


def _require_sign_in(w: CareersWorld, rng: random.Random) -> Result:
    w.form_open = False
    return Result(
        True,
        [_cmd(f"sudo git -C {ROOT} merge fix/sign-in-to-apply", "Fast-forward\n apply.php | 3 +++")],
        "Strangers can no longer upload anything. Files that are already there stay there.",
    )


def _move_password(w: CareersWorld, rng: random.Random) -> Result:
    w.config_readable = False
    w.database_password = "changed"
    return Result(
        True,
        [_cmd("sudo /srv/ops/rotate-db-password --store systemd-creds", "Password changed. config.php no longer contains it.")],
        "The database has a new password, and it is no longer written in the website's files.",
    )


def _lock_files(w: CareersWorld, rng: random.Random) -> Result:
    w.site_writable = False
    return Result(
        True,
        [
            _cmd(f"sudo chown -R root:root {ROOT}"),
            _cmd(f"sudo chown www-data {ROOT}/uploads"),
        ],
        "The website can write only to the upload folder. Files that were already added are still there.",
    )


def _encrypt_records(w: CareersWorld, rng: random.Random) -> Result:
    w.records_encrypted = True
    return Result(
        True,
        [_cmd("sudo php /srv/ops/encrypt-applicants.php", "1,377 rows encrypted")],
        "The applicants' personal details are encrypted inside the database.",
    )


DEFENDER_MOVES = (
    Move(
        id="read_web_log",
        typed=("cat|less|more|tail|head|grep *nginx/access.log",),
        side="defender",
        title="Read the website log",
        seconds=90,
        available=lambda w: True,
        run=_read_web_log,
        weight=lambda w: 6 if not w.attack_seen else 2,
        why="The website log shows what visitors have been sending and opening.",
        next_step="Follow up on any file that does not belong.",
        guide=(
            "Shows visitors' requests since the last look, with their addresses. Uploads and repeated requests to a "
            "PHP file stand out here."
        ),
        lesson="A visitor who uploads a file and then keeps sending requests to that same file is almost certainly using a web shell.",
        prevention="Set up an alert for requests to programs inside the upload folder.",
    ),
    Move(
        id="check_uploads",
        typed=("find|ls|dir *careers/uploads*",),
        side="defender",
        title="Look for programs among the uploads",
        seconds=45,
        available=lambda w: True,
        run=_check_uploads,
        weight=lambda w: 1 if "upload" in w.seen else 4,
        why="This folder should hold CVs and nothing else.",
        next_step="Delete anything that can run.",
        guide="Shows whether there is a program among the uploads right now. It does not find copies elsewhere on the site.",
        lesson="Uploads come from strangers. A PHP file among them is a program somebody wants your server to run.",
        prevention="Scan the folder automatically, and store uploads where the web server cannot open them.",
    ),
    Move(
        id="read_programs",
        typed=("journalctl _UID=33", "journalctl _UID=www-data", "ps *", "ausearch *"),
        side="defender",
        title="See what the website has been running",
        seconds=90,
        available=lambda w: True,
        run=_read_programs,
        weight=lambda w: 2.5,
        why="If someone controls the website, their commands run under its name.",
        next_step="Undo what those commands did.",
        guide=(
            "Shows the commands run under the website's account since the last look: whether someone controls it, what "
            "they read and whether they copied a file."
        ),
        lesson="A website answers requests. When its account starts a shell, copies files or dumps a database, someone else is driving.",
        prevention="Raise an alert whenever the web server's account starts a shell.",
    ),
    Move(
        id="compare_site",
        typed=("git status", "git diff", "find *careers *.php*", "find *careers/theme*", "ls *careers/theme*"),
        side="defender",
        title="Compare the site with a clean copy",
        seconds=90,
        available=lambda w: w.attack_seen,
        run=_compare_site,
        weight=lambda w: 0.5 if SECOND in w.found_files else 2.5,
        why="They may have left more than the file I know about.",
        next_step="Delete anything that is not ours.",
        guide="Finds files outside the upload folder that do not belong to the site, such as a hidden copy.",
        lesson="Comparing every file with the original shows additions and changes that a quick look would miss.",
        prevention="Run this comparison automatically every few minutes.",
    ),
    block_address(ADMIN, lambda w: "Their files are still on the server." if w.found_files else ""),
    Move(
        id="delete_upload",
        typed=("rm|mv|shred|unlink *uploads/cv.php",),
        side="defender",
        title="Delete the uploaded program",
        seconds=30,
        available=lambda w: FIRST in w.found_files,
        run=_delete_first,
        weight=lambda w: 4,
        why="This file is their remote control. It has to go now.",
        next_step="Look for copies, then fix the form.",
        guide=(
            "Removes the uploaded program, so no more commands can be sent through it. Another can be uploaded while "
            "the form accepts programs, and a hidden copy would still work."
        ),
        lesson="Deleting the web shell cuts the attacker off, unless they uploaded another or hid a copy.",
        prevention="Keep a copy of the file for the investigation, then fix the form that let it in.",
    ),
    Move(
        id="delete_hidden",
        typed=("rm|mv|shred|unlink *theme/footer-old.php", "git clean *"),
        side="defender",
        title="Delete the hidden copy",
        seconds=30,
        available=lambda w: SECOND in w.found_files,
        run=_delete_second,
        weight=lambda w: 10,
        why="As long as this copy exists, they can come back whenever they like.",
        next_step="Stop the website from changing its own files.",
        guide=(
            "Removes the copy hidden among the site's files. Someone who can still run commands could plant another "
            "while those files can be changed."
        ),
        lesson="This was the attacker's spare key. It would have survived every fix to the upload form.",
        prevention="Reinstall the site from a clean copy when you can. It is safer than hunting for single files.",
    ),
    Move(
        id="no_programs",
        typed=("echo|printf|tee *uploads* *nginx*", "sed *uploads* *nginx*"),
        side="defender",
        title="Stop programs in the upload folder",
        seconds=120,
        vulnerabilities=("runs_uploads",),
        available=lambda w: bool(w.seen & {"upload", "run"}) and w.uploads_run,
        run=_no_programs,
        weight=lambda w: 5,
        why="Even if someone uploads a program, the server should never run it.",
        next_step="Fix the form too.",
        guide=(
            "Makes every program in the upload folder harmless, whether it is there now or arrives later. A copy "
            "hidden elsewhere on the site still runs."
        ),
        lesson="The web server now treats everything in the folder as plain text. An uploaded program becomes a harmless file.",
        prevention="Make this the default on every site that accepts files.",
    ),
    Move(
        id="pdf_only",
        typed=("git merge|pull|cherry-pick|checkout *pdf-only*",),
        side="defender",
        title="Accept only PDF files",
        seconds=300,
        vulnerabilities=("any_type",),
        available=lambda w: bool(w.seen & {"upload", "run"}) and w.any_file_type,
        run=_pdf_only,
        weight=lambda w: 3,
        why="A CV form has no reason to accept programs.",
        next_step="Remove what was already uploaded.",
        guide="Makes the form refuse new programs. A program that is already on the server keeps working.",
        lesson="The form checks the content of each file, not only its name. It stops new programs, but does not remove old ones.",
        prevention="Check file types on the server. A check in the visitor's browser is easy to skip.",
    ),
    Move(
        id="require_sign_in",
        typed=("git merge|pull|cherry-pick|checkout *sign-in-to-apply*",),
        side="defender",
        title="Ask applicants to sign in",
        seconds=300,
        vulnerabilities=("open_form",),
        available=lambda w: bool(w.seen & {"upload", "run"}) and w.form_open,
        run=_require_sign_in,
        weight=lambda w: 1.5,
        why="Nobody should be able to put files on our server without saying who they are.",
        next_step="Check the files that came in before this.",
        guide="Stops strangers from uploading anything. A program that is already on the server keeps working.",
        lesson="With an account behind each upload, a bad file can be traced, limited and removed.",
        prevention="Limit how many files each account can send.",
    ),
    Move(
        id="move_password",
        typed=("rotate-db-password", "mysql|mariadb ~*alter*user*careers*", "mysql|mariadb ~*set*password*careers*"),
        side="defender",
        title="Change and move the database password",
        seconds=180,
        vulnerabilities=("plain_password",),
        available=lambda w: bool(w.seen & {"run", "config", "hide"}) and w.config_readable,
        run=_move_password,
        weight=lambda w: 5 if "config" in w.seen else 2,
        why="They could read every file of the website, so they probably have this password.",
        next_step="Make sure they have no other way in.",
        guide=(
            "Makes a stolen database password useless and keeps the new one out of the website's files. Without it the "
            "records cannot be copied, even by someone who can still run commands."
        ),
        lesson="A new password makes the stolen one useless. Keeping it out of the website's files protects the new one.",
        prevention="Keep passwords in a secret store, and change them on a schedule.",
    ),
    Move(
        id="lock_files",
        typed=("chown root*|-R *careers*", "chmod *-w* *careers*"),
        side="defender",
        title="Make the site's files read-only",
        seconds=60,
        vulnerabilities=("writable_site",),
        available=lambda w: bool(w.seen & {"run", "hide"}) and w.site_writable,
        run=_lock_files,
        weight=lambda w: 3 if "hide" in w.seen else 1.5,
        why="The website should serve its files, not change them.",
        next_step="Compare the site with a clean copy.",
        guide=(
            "Stops the website's account from adding or changing programs outside the upload folder. Copies that are "
            "already there keep working."
        ),
        lesson="The website can no longer add or change programs, so a copy cannot be hidden among them. Existing copies stay.",
        prevention="Publish changes with a separate account that the website cannot use.",
    ),
    Move(
        id="encrypt_records",
        typed=("php *encrypt-applicants*",),
        side="defender",
        title="Encrypt the applicants' records",
        seconds=600,
        vulnerabilities=("plain_records",),
        available=lambda w: bool(w.seen & {"run", "config", "hide"}) and not w.records_encrypted,
        run=_encrypt_records,
        weight=lambda w: 1.2,
        why="If they do copy the records, the copy should be useless.",
        next_step="Go back to closing their way in.",
        guide="Makes copied records unreadable, whichever way they are taken. It does not remove the attacker or close a way in.",
        lesson="The key is kept outside the database, so a stolen copy of the table cannot be read.",
        prevention="Encrypt personal details from the start, and delete what you no longer need.",
    ),
)

DECOYS = (
    decoy(
        id="scan_ports",
        side="attacker",
        title="Scan for other open services",
        command=f"nmap -sV {TARGET}",
        output="80/tcp open  http  nginx 1.24.0\nNot shown: 999 filtered ports",
        summary="Only the website is open.",
        lesson="The firewall is set up well here. The way in is a page on the website itself.",
        typed=("nmap *",),
        seconds=300,
    ),
    decoy(
        id="upload_real_cv",
        side="attacker",
        title="Upload an ordinary PDF",
        command=f'curl -s -F "cv=@cv.pdf" {SITE}/careers/apply',
        output="Thank you! Your CV was saved as /uploads/cv.pdf",
        summary="The form works. A PDF cannot run commands, though.",
        lesson="A document does not give the attacker any control. The form has to accept a program for that.",
        typed=("curl|wget *@*.pdf* *careers/apply*",),
        seconds=60,
    ),
    decoy(
        id="read_robots",
        side="attacker",
        title="Read the site's robots file",
        command=f"curl -s {SITE}/robots.txt",
        output="User-agent: *\nAllow: /",
        summary="It hides nothing.",
        lesson="This file sometimes gives away hidden pages. Here it holds nothing useful.",
        typed=("curl|wget */robots.txt",),
        seconds=30,
    ),
    decoy(
        id="restart_site",
        side="defender",
        title="Restart the website",
        command="sudo systemctl restart nginx",
        output="",
        summary="The website is back, and so are any files the attacker added.",
        lesson="A web shell is a file. It survives a restart, and even a full reboot.",
        typed=("systemctl|service restart nginx|php8.3-fpm",),
        prompt=ADMIN,
    ),
    decoy(
        id="rename_form",
        side="defender",
        title="Move the form to another address",
        command=f"sudo mv {ROOT}/careers/apply {ROOT}/careers/apply-now",
        output="",
        summary="The form has a new address, and the careers page links to it.",
        lesson="Anyone can follow the link to the new address, so hiding the form does not protect it.",
        typed=("mv *careers/apply*",),
        prompt=ADMIN,
    ),
    decoy(
        id="scan_ssh_log",
        side="defender",
        title="Read the SSH login log",
        command="sudo journalctl -u ssh -n 20",
        output="-- No entries --",
        summary="Nobody has logged in over SSH.",
        lesson="A web shell works through ordinary web requests, so it never appears in the login log.",
        typed=("journalctl -u ssh|sshd", "who", "last", "w"),
        prompt=ADMIN,
    ),
)


def situation(w: CareersWorld, side: Side) -> list[str]:
    if side == "defender":
        found = [
            ("upload" in w.seen, "Someone uploaded a program through the CV form."),
            ("run" in w.seen, "Someone has been running commands through the website."),
            ("config" in w.seen, "The settings file with the database password was read."),
            (FIRST in w.found_files, f"There is an attacker's file at {ROOT}/{FIRST}."),
            (SECOND in w.found_files, f"There is an attacker's file at {ROOT}/{SECOND}."),
            (not w.uploads_run, "The upload folder no longer runs programs."),
            (not w.any_file_type, "The form accepts only PDF files."),
            (not w.form_open, "Applicants must sign in."),
            (not w.config_readable, "The database password is new and out of the website's files."),
            (not w.site_writable, "The site's files are read-only."),
            (w.records_encrypted, "The applicants' records are encrypted."),
        ]
        return w.defender_address_facts() + [text for yes, text in found if yes]
    lost_first = w.form_found and not w.uploaded and w.using is None and w.planted
    found = [
        (w.form_found and not (w.form_closed or w.type_refused), "The form at /careers/apply accepts files from anyone."),
        (w.form_closed, "The form now asks visitors to sign in."),
        (w.type_refused, "The form now accepts only PDF files."),
        (w.uploaded and w.using is None and not w.programs_refused, f"Your program cv.php is at /{FIRST}."),
        (w.programs_refused, "The upload folder no longer runs programs."),
        (lost_first, "Your uploaded file is gone."),
        (w.using is not None, f"You can run commands on the server through /{w.using}, with -d \"c=COMMAND\"."),
        (w.password is not None, f"You know the database password: {w.password}. The database is careers, the table applicants."),
        (w.config_refused, "The settings file no longer contains the password."),
        (w.planted and not w.planted_gone, f"You hid a copy at /{SECOND}."),
        (w.planted_gone, "Your hidden copy is gone."),
        (w.copied > 0, f"You have {w.copied:.0%} of the applicants' records."),
        (w.records_unreadable, "The applicants' records are encrypted."),
    ]
    return w.attacker_address_facts() + [text for yes, text in found if yes]


def new_world(rng: random.Random) -> CareersWorld:
    return CareersWorld(addresses=pick_addresses(rng, (1, 2, 3, 3)), slow_line=rng.random() < 0.35)


SCENARIO = Scenario(
    id="web-shell",
    name="Web shell",
    summary=(
        "An attacker uploads a program where a company expects a CV, uses it to control the web server "
        "and goes after the applicants' records."
    ),
    attacker_goal="Copy the applicants' records from the company's database.",
    defender_goal="Notice the intruder, remove every file they left, close their way in and keep the applicants' records safe.",
    attacker_brief=(
        f"Your target is a company website at {SITE}. Its careers page is at /careers/apply. "
        "You have a small program, cv.php, that runs any command it is sent. "
        f"The website's files are in {ROOT}, and its settings are in config.php."
    ),
    defender_brief=(
        f"You look after web02, a company website in {ROOT}. Applicants send their CV through the careers page, and the "
        f"files land in {ROOT}/uploads. The site runs as the user www-data, number 33. Staff work from {OFFICE}. "
        "The site's code is a git repository, and the developers keep tested fixes there as the branches fix/pdf-only and "
        "fix/sign-in-to-apply. Maintenance scripts are in /srv/ops: rotate-db-password and encrypt-applicants.php."
    ),
    situation=situation,
    evidence=lambda w: set(w.seen) | ({"probe"} if w.seen else set()),
    asset="Applicants' records",
    defender_prompt=ADMIN,
    cleanup_turns=11,
    stages=(
        Stage("probe", "Find the form"),
        Stage("upload", "Upload"),
        Stage("run", "Take control"),
        Stage("config", "Find password"),
        Stage("hide", "Hide a copy"),
        Stage("steal", "Steal data"),
    ),
    vulnerabilities=(
        Vulnerability(
            "open_form",
            "Anyone can upload files",
            "The careers form accepts files from strangers without an account.",
            lambda w: w.form_open,
        ),
        Vulnerability(
            "any_type",
            "Form accepts any kind of file",
            "The form asks for a CV but never checks what it receives.",
            lambda w: w.any_file_type,
        ),
        Vulnerability(
            "runs_uploads",
            "Upload folder runs programs",
            "The web server runs PHP files from the folder where uploads are kept.",
            lambda w: w.uploads_run,
        ),
        Vulnerability(
            "plain_password",
            "Password in a settings file",
            "The database password is written in a file that the website can read.",
            lambda w: w.config_readable,
        ),
        Vulnerability(
            "writable_site",
            "Website can change its own files",
            "Whoever controls the website can add programs to it.",
            lambda w: w.site_writable,
        ),
        Vulnerability(
            "plain_records",
            "Unencrypted applicants' records",
            "Anyone with the database password can read the personal details.",
            lambda w: not w.records_encrypted,
        ),
    ),
    moves=ATTACKER_MOVES + DEFENDER_MOVES + DECOYS,
    new_world=new_world,
    attacker_has_way_in=attacker_has_way_in,
)
