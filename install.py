#! /bin/python3

import argparse
import sys
import logging
import os
import http.client
import json
import keyword
import pathlib
import re
import shutil
import tempfile
import textwrap
import secrets
import subprocess
import shlex
import random
from urllib.parse import urlparse

API_BASE_URI = "/api/v1"
CMD_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
LEGACY_SQLITE_PREFIX = "/usr/sqlite330"
TOOLSET_ENABLE = "/opt/rh/devtoolset-11/enable"

DEFAULT_PYTHON_VERSION = "auto"
DEFAULT_DJANGO_VERSION = "6.0.*"
DEFAULT_PROJECT_NAME = "myproject"
DEFAULT_ADMIN_URI = "/admin/"
PROJECT_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
PYTHON_VERSION_RE = re.compile(r"3\.\d+(?:\.\d+)?")
DJANGO_VERSION_RE = re.compile(r"\d{1,4}\.\d+(?:\.(?:\*|\d+(?:(?:a|b|rc)\d+)?))?")

# OSVar names that the orchestrator sets when the postgres branch is enabled; fetched via the Opalstack API at install time because Opalstack does not source user OSVars into the installer's process environment.
DB_ENV_VARS = ("DB_NAME", "DB_USER", "DB_PASS", "DB_HOST", "DB_PORT")
DB_ENGINE_DEFAULT = "django.db.backends.postgresql"

# OSVar names that the orchestrator sets when the static-app branch is enabled; fetched via the Opalstack API at install time for the same reason.
STATIC_ENV_VARS = ("STATIC_ROOT", "STATIC_URL")

# OSVar names that the orchestrator sets when the media-app branch is enabled; fetched via the Opalstack API at install time for the same reason.
MEDIA_ENV_VARS = ("MEDIA_ROOT", "MEDIA_URL")

# OSVar name that the orchestrator sets to the site's public domain; used to pin ALLOWED_HOSTS.
SITE_DOMAIN_ENV_VAR = "SITE_DOMAIN"

UWSGI_CONF_TEMPLATE = textwrap.dedent("""\
    [uwsgi]
    master = True
    http-socket = 127.0.0.1:{port}
    virtualenv = {appdir}/env/
    daemonize = /home/{osuser_name}/logs/apps/{app_name}/uwsgi.log
    pidfile = {appdir}/tmp/uwsgi.pid
    workers = 2
    threads = 2

    # adjust the following to point to your project
    python-path = {appdir}/{project_name}
    wsgi-file = {appdir}/{project_name}/{project_name}/wsgi.py
    touch-reload = {appdir}/{project_name}/{project_name}/wsgi.py
    """)

START_SCRIPT_TEMPLATE = textwrap.dedent("""\
    #!/bin/bash
    set -e
    . {appdir}/runtime.env
    mkdir -p {appdir}/tmp
    PIDFILE="{appdir}/tmp/uwsgi.pid"

    if [ -e "$PIDFILE" ] && (pgrep -u {osuser_name} | grep -x -f $PIDFILE &> /dev/null); then
      echo "uWSGI for {app_name} already running."
      exit 99
    fi

    exec {appdir}/env/bin/uwsgi --ini {appdir}/uwsgi.ini
    """)

STOP_SCRIPT_TEMPLATE = textwrap.dedent("""\
    #!/bin/bash
    PIDFILE="{appdir}/tmp/uwsgi.pid"

    if [ ! -e "$PIDFILE" ]; then
        echo "$PIDFILE missing, maybe uWSGI is already stopped?"
        exit 99
    fi

    PID=$(cat $PIDFILE)

    if [ -e "$PIDFILE" ] && (pgrep -u {osuser_name} | grep -x -f $PIDFILE &> /dev/null); then
      {appdir}/env/bin/uwsgi --stop $PIDFILE
      sleep 3
    fi

    if [ -e "$PIDFILE" ] && (pgrep -u {osuser_name} | grep -x -f $PIDFILE &> /dev/null); then
      echo "uWSGI did not stop, killing it."
      sleep 3
      kill -9 $PID
    fi
    rm -f $PIDFILE
    echo "Stopped."
    """)

AXES_SETTINGS_BLOCK = textwrap.dedent("""\

    #
    #    DJANGO AXES
    #

    AUTHENTICATION_BACKENDS = [
        'axes.backends.AxesStandaloneBackend',
        'django.contrib.auth.backends.ModelBackend',
    ]

    # axes: brute-force protection
    AXES_ENABLED = True
    AXES_FAILURE_LIMIT = 5
    # datetime.timedelta or hours as int; attempts forgotten after this
    AXES_COOLOFF_TIME = 1
    # locks on the username and ip_address
    AXES_LOCKOUT_PARAMETERS = [['username', 'ip_address']]
    # successful login clears that user's failure counter
    AXES_RESET_ON_SUCCESS = True

    # custom message shown on lockout (default is a plain 429 response)
    AXES_LOCKOUT_TEMPLATE = None          # or 'lockout.html' if you make one
    AXES_VERBOSE = False
    """)

README_TEMPLATE = textwrap.dedent("""\
    # Opalstack Django README

    ## Post-install steps

    Please take the following steps before you begin to use your Django
    installation:

    1. Connect your Django application to a site route in the control panel.

    2. Verify ALLOWED_HOSTS in {appdir}/{project_name}/{project_name}/settings.py
       matches your site's domains (the installer pins it to the SITE_DOMAIN
       OSVar when present). Example:

           ALLOWED_HOSTS = ['domain.com', 'www.domain.com']

    3. Run the following commands to restart your Django instance:

       {appdir}/stop
       {appdir}/start

    4. Enable Let's Encrypt and Encrypt All Traffic on the Opalstack site
       before signing in. Cookies are marked Secure and require HTTPS.

    5. Create the first administrator over SSH by running:

       {appdir}/env/bin/python {appdir}/{project_name}/manage.py createsuperuser

    ## Using your own project

    If you want to serve your own Django project from this instance:

    1. Upload your project directory to {appdir}

    2. Activate the app's environment:

           source {appdir}/env/bin/activate

    3. Install your project's Python dependencies with pip.

    4. Edit {appdir}/uwsgi.ini to point `wsgi-file` and `touch-reload` at your project's WSGI handler

    5. Run the following commands to restart your Django instance:

       {appdir}/stop
       {appdir}/start

    ## More info

    See https://docs.opalstack.com/topic-guides/django/ for more information.
    """)


class OpalstackAPITool:
    """simple wrapper for http.client get and post"""

    def __init__(self, host, base_uri, authtoken, user, password):
        self.host = host
        self.base_uri = base_uri
        self.headers = {"Content-Type": "application/json"}

        if not authtoken:
            payload = json.dumps({"username": user, "password": password})
            authtoken = self.post("/login/", payload).get("token")
            if not authtoken:
                raise RuntimeError("Opalstack did not return an API token.")
        self.headers["Authorization"] = f"Token {authtoken}"

    def _request(self, method, endpoint, payload=None):
        conn = http.client.HTTPSConnection(self.host, timeout=30)
        try:
            conn.request(method, self.base_uri + endpoint, payload, headers=self.headers)
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise RuntimeError(f"Opalstack API {method} {endpoint} returned HTTP {response.status}.")
            body = response.read()
        finally:
            conn.close()
        result = json.loads(body) if body else None
        return result

    def get(self, endpoint):
        result = self._request("GET", endpoint)
        return result

    def post(self, endpoint, payload):
        result = self._request("POST", endpoint, payload)
        return result


def create_file(path, contents, writemode="w", perms=0o600):
    """make a file, perms are passed as octal"""
    with open(path, writemode) as f:
        f.write(contents)
    os.chmod(path, perms)
    logging.info(f"Created file {path} with permissions {oct(perms)}")


def run_command(cmd, env=CMD_ENV):
    """ Runs a command and streams its output to the installer log. """
    arguments = shlex.split(cmd) if isinstance(cmd, str) else list(map(str, cmd))
    logging.info("Running: %s", " ".join(map(shlex.quote, arguments)))
    result = subprocess.run(arguments, env=env, check=True)
    return result


def add_cronjob(cronjob):
    """ Appends a job while preserving the existing crontab. """
    existing = subprocess.run(
        ["crontab", "-l"], env=dict(CMD_ENV, LC_ALL="C"),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if existing.returncode and not (
        existing.returncode == 1 and b"no crontab for" in existing.stderr
    ):
        raise RuntimeError("Could not read the existing crontab.")
    job = cronjob.encode("utf-8")
    if job not in existing.stdout.splitlines():
        with tempfile.NamedTemporaryFile() as handle:
            handle.write(existing.stdout.rstrip(b"\n") + b"\n" + job + b"\n")
            handle.flush()
            run_command(["crontab", handle.name])
    return None


def build_databases_block(engine, name, user, password, host, port):
    """builds a Django DATABASES literal using repr to escape values safely"""
    return (
        "DATABASES = {\n"
        "    'default': {\n"
        f"        'ENGINE': {engine!r},\n"
        f"        'NAME': {name!r},\n"
        f"        'USER': {user!r},\n"
        f"        'PASSWORD': {password!r},\n"
        f"        'HOST': {host!r},\n"
        f"        'PORT': {port!r},\n"
        "    },\n"
        "}"
    )


def rewrite_databases_in_settings(settings_path, new_block):
    """replaces the existing DATABASES = {...} literal in settings.py by walking braces"""
    with open(settings_path, "r", encoding="utf-8") as f:
        text = f.read()
    marker = "DATABASES = {"
    start = text.find(marker)
    if start < 0:
        raise RuntimeError(f"DATABASES marker not found in {settings_path}")
    depth = 0
    end = None
    for i in range(start + len(marker) - 1, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end is None:
        raise RuntimeError(f"Unbalanced braces in DATABASES block in {settings_path}")
    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(text[:start] + new_block + text[end:])


def fetch_osvars_for_osuser(api, osuser_id):
    """returns a {name: content} dict of OSVars attached to the given osuser id"""
    all_osvars = api.get("/osvar/list/")
    result = {}
    for v in all_osvars:
        if osuser_id in (v.get("osusers") or []):
            result[v.get("name")] = v.get("content")
    return result


def rewrite_static_in_settings(settings_path, static_url, static_root):
    """replaces the existing STATIC_URL line and ensures STATIC_ROOT is set to the Opalstack STA app dir"""
    with open(settings_path, "r", encoding="utf-8") as f:
        text = f.read()
    new_static_url_line = f"STATIC_URL = {static_url!r}"
    new_static_root_line = f"STATIC_ROOT = {static_root!r}"
    static_url_re = re.compile(r"^STATIC_URL\s*=.*$", re.MULTILINE)
    static_root_re = re.compile(r"^STATIC_ROOT\s*=.*$", re.MULTILINE)
    if static_url_re.search(text):
        text = static_url_re.sub(new_static_url_line, text, count=1)
    else:
        text = text.rstrip() + "\n\n" + new_static_url_line + "\n"
    if static_root_re.search(text):
        text = static_root_re.sub(new_static_root_line, text, count=1)
    else:
        text = text.rstrip() + "\n" + new_static_root_line + "\n"
    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(text)


def rewrite_allowed_hosts_in_settings(settings_path, hosts):
    """replaces the ALLOWED_HOSTS line with the given host list"""
    with open(settings_path, "r", encoding="utf-8") as f:
        text = f.read()
    new_line = f"ALLOWED_HOSTS = {hosts!r}"
    allowed_hosts_re = re.compile(r"^ALLOWED_HOSTS\s*=.*$", re.MULTILINE)
    if not allowed_hosts_re.search(text):
        raise RuntimeError(f"ALLOWED_HOSTS line not found in {settings_path}")
    text = allowed_hosts_re.sub(new_line, text, count=1)
    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(text)


def rewrite_debug_in_settings(settings_path, debug_value):
    """replaces the DEBUG line with the given boolean value"""
    with open(settings_path, "r", encoding="utf-8") as f:
        text = f.read()
    new_line = f"DEBUG = {bool(debug_value)!r}"
    debug_re = re.compile(r"^DEBUG\s*=.*$", re.MULTILINE)
    if not debug_re.search(text):
        raise RuntimeError(f"DEBUG line not found in {settings_path}")
    text = debug_re.sub(new_line, text, count=1)
    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(text)


def rewrite_media_in_settings(settings_path, media_url, media_root):
    """replaces the existing MEDIA_URL line and ensures MEDIA_ROOT is set to the Opalstack STA app dir"""
    with open(settings_path, "r", encoding="utf-8") as f:
        text = f.read()
    new_media_url_line = f"MEDIA_URL = {media_url!r}"
    new_media_root_line = f"MEDIA_ROOT = {media_root!r}"
    media_url_re = re.compile(r"^MEDIA_URL\s*=.*$", re.MULTILINE)
    media_root_re = re.compile(r"^MEDIA_ROOT\s*=.*$", re.MULTILINE)
    if media_url_re.search(text):
        text = media_url_re.sub(new_media_url_line, text, count=1)
    else:
        text = text.rstrip() + "\n\n" + new_media_url_line + "\n"
    if media_root_re.search(text):
        text = media_root_re.sub(new_media_root_line, text, count=1)
    else:
        text = text.rstrip() + "\n" + new_media_root_line + "\n"
    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(text)


def append_to_settings_list(text, marker, new_entry, settings_path):
    """inserts an entry before the closing bracket of a flat settings list"""
    start = text.find(marker)
    if start < 0:
        raise RuntimeError(f"{marker!r} marker not found in {settings_path}")
    end = text.find("]", start)
    if end < 0:
        raise RuntimeError(f"Unterminated {marker!r} list in {settings_path}")
    return text[:end] + f"    {new_entry!r},\n" + text[end:]


def wire_axes_in_settings(settings_path):
    """registers django-axes: app, middleware, and the settings block at the end"""
    with open(settings_path, "r", encoding="utf-8") as f:
        text = f.read()
    if "axes" in text:
        raise RuntimeError(f"axes already referenced in {settings_path}")
    text = append_to_settings_list(text, "INSTALLED_APPS = [", "axes", settings_path)
    # AxesMiddleware must be last so every earlier middleware has already run
    text = append_to_settings_list(
        text, "MIDDLEWARE = [", "axes.middleware.AxesMiddleware", settings_path
    )
    text = text.rstrip() + "\n" + AXES_SETTINGS_BLOCK
    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(text)


def django_requirement(version):
    """ Uses a release series or a specific Django version. """
    if not DJANGO_VERSION_RE.fullmatch(version):
        raise ValueError("Use a Django release series such as 6.1.* or a version such as 6.1.3.")
    result = "Django==" + (version + ".*" if version.count(".") == 1 else version)
    return result


def select_python(version, django_version=DEFAULT_DJANGO_VERSION):
    """ Locates and verifies the requested Python interpreter. """
    if version == "auto":
        django_series, _, django_patch = django_version.rpartition(".")
        if django_version == "6.1" or django_series == "6.1":
            candidates = ("3.14", "3.13", "3.12")
            if django_version == "6.1" or django_patch == "*" or (
                django_patch.isdigit() and int(django_patch) >= 3
            ):
                candidates = ("3.15", *candidates)
        else:
            candidates = ("3.12",)
    elif PYTHON_VERSION_RE.fullmatch(version):
        candidates = (version,)
    else:
        raise ValueError("Use 'auto' or a Python version such as 3.14 or 3.14.1.")

    for candidate in candidates:
        series = ".".join(candidate.split(".")[:2])
        result = shutil.which(f"python{candidate}", path=CMD_ENV["PATH"])
        if result is None and series != candidate:
            result = shutil.which(f"python{series}", path=CMD_ENV["PATH"])
        if result:
            break
    else:
        raise RuntimeError(
            "No requested Python interpreter is available on this Opalstack server. "
            f"Tried {', '.join(candidates)}."
        )

    actual_version = subprocess.check_output(
        [result, "-c", "import sys; print('.'.join(map(str, sys.version_info[:3])))"],
        env=CMD_ENV,
    ).decode("utf-8").strip()
    if actual_version != candidate and not (
        candidate == series and actual_version.startswith(series + ".")
    ):
        raise RuntimeError(f"Requested Python {candidate}, but {result} runs {actual_version}.")
    logging.info("Selected Python %s at %s.", actual_version, result)
    return result


def select_sqlite(python, sqlite_prefix):
    """ Finds a SQLite library that the selected Django version can use. """
    probe = (
        "import sqlite3; "
        "from django.db.backends.sqlite3.base import DatabaseFeatures; "
        "minimum = DatabaseFeatures.minimum_database_version; "
        "print('SQLite {} (Django requires {})'.format(sqlite3.sqlite_version, minimum)); "
        "raise SystemExit(sqlite3.sqlite_version_info < minimum if minimum else False)"
    )
    candidates = (sqlite_prefix,) if sqlite_prefix else (None, LEGACY_SQLITE_PREFIX)
    result = None
    for prefix in candidates:
        result = CMD_ENV.copy()
        if prefix:
            directory = pathlib.PurePosixPath(prefix)
            if not directory.is_absolute():
                raise ValueError("sqlite_prefix must point to an absolute installation directory.")
            library_path = directory / "lib"
            if not pathlib.Path(library_path / "libsqlite3.so.0").is_file():
                if sqlite_prefix:
                    raise ValueError(f"No libsqlite3.so.0 found in {library_path}.")
                continue
            result["LD_LIBRARY_PATH"] = str(library_path)
            result["PATH"] = f"{directory / 'bin'}:{result['PATH']}"
        check = subprocess.run(
            [str(python), "-c", probe], env=result, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        output = check.stdout.decode("utf-8", errors="replace").strip()
        if check.returncode == 0:
            logging.info("%s using %s.", output, prefix or "the Python default library")
            break
        logging.warning("SQLite check failed for %s. %s", prefix or "the Python default library", output)
    else:
        raise RuntimeError(
            "No compatible SQLite library was found. Supply --sqlite-prefix for a newer "
            "server-installed library, select a different Python, or use PostgreSQL."
        )
    return result


def configure_production_settings(settings_path, site_domain):
    """ Applies production settings and registers the scaffold's built-in extensions. """
    path = pathlib.Path(settings_path)
    path.chmod(0o600)
    text = path.read_text(encoding="utf-8")
    text, replacements = re.subn(
        r"(?m)^SECRET_KEY\s*=[^\n]*",
        lambda match: f"SECRET_KEY = {secrets.token_urlsafe(64)!r}",
        text,
    )
    if replacements != 1:
        raise RuntimeError(f"Expected one SECRET_KEY assignment in {path}.")
    header = "INSTALLED_APPS = [\n"
    if header not in text:
        raise RuntimeError(f"INSTALLED_APPS not found in {path}.")
    text = text.replace(header, header + "    'admin_interface',\n    'colorfield',\n", 1)
    text = append_to_settings_list(text, "INSTALLED_APPS = [", "markdownx", path)
    settings = {
        "X_FRAME_OPTIONS": "SAMEORIGIN",
        "SILENCED_SYSTEM_CHECKS": ["security.W019"],
        "LOGIN_URL": "admin:login",
        "SESSION_COOKIE_SECURE": True,
        "CSRF_COOKIE_SECURE": True,
        "CSRF_TRUSTED_ORIGINS": [f"https://{site_domain}"] if site_domain else [],
    }
    buffer_for_lines = [f"{name} = {value!r}" for name, value in settings.items()]
    path.write_text(text.rstrip() + "\n\n" + "\n".join(buffer_for_lines) + "\n", encoding="utf-8")
    return None


def normalize_admin_uri(admin_uri):
    """ Normalizes a URL path for the Django admin. """
    route = str(admin_uri).strip().strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", route):
        raise ValueError("admin_uri must be a path with letters, digits, hyphens, or underscores.")
    result = f"/{route}/"
    return result


def rewrite_admin_route(text, admin_uri):
    """ Sets the route of the standard Django admin URL pattern. """
    route = normalize_admin_uri(admin_uri).lstrip("/")
    result, replacement_count = re.subn(
        r"""(?m)(^|(?<=\[)|(?<=,))([ \t]*path\(\s*)(['"])[^'"\r\n]*\3"""
        r"""(\s*,\s*admin\.site\.urls\s*,?\s*\))""",
        lambda match: f"{match[1]}{match[2]}{route!r}{match[4]}",
        text,
    )
    if replacement_count != 1:
        raise ValueError("Expected one path(..., admin.site.urls) in the Django project URLconf.")
    return result


def main():
    """run it"""
    # grab args from cmd or env

    parser = argparse.ArgumentParser(description="Installs Django on Opalstack account")

    parser.add_argument(
        "-i",
        dest="app_uuid",
        help="UUID of the base app",
        default=os.environ.get("UUID"),
    )
    parser.add_argument(
        "-n",
        dest="app_name",
        help="name of the base app",
        default=os.environ.get("APPNAME"),
    )
    parser.add_argument(
        "-t",
        dest="opal_token",
        help="API auth token",
        default=os.environ.get("OPAL_TOKEN"),
    )
    parser.add_argument(
        "-u",
        dest="opal_user",
        help="Opalstack account name",
        default=os.environ.get("OPAL_USER"),
    )
    parser.add_argument(
        "-p",
        dest="opal_password",
        help="Opalstack account password",
        default=os.environ.get("OPAL_PASS"),
    )
    parser.add_argument(
        "--python-version",
        dest="python_version",
        help="Server Python for the virtualenv (auto, a series such as 3.14, or an exact version)",
    )
    parser.add_argument(
        "--django-version",
        dest="django_version",
        help="Django release series or exact version (e.g. 6.1.* or 6.1.3)",
    )
    parser.add_argument("--sqlite-prefix", help="Prefix of a trusted server-installed SQLite library")
    parser.add_argument(
        "--project-name",
        dest="project_name",
        help="Django project (Python package) name (e.g. myproject)",
        default=os.environ.get("PROJECT_NAME", DEFAULT_PROJECT_NAME),
    )
    args = parser.parse_args()

    # validate Django project name (must be a valid Python identifier and not a keyword)
    if not PROJECT_NAME_RE.match(args.project_name) or keyword.iskeyword(
        args.project_name
    ):
        sys.exit(f"Invalid Django project name: {args.project_name!r}")

    # init logging
    logging.basicConfig(
        level=logging.INFO, format="[%(asctime)s] %(levelname)s: %(message)s"
    )
    os.umask(0o077)
    logging.info(f"Started installation of Django app {args.app_name}")
    api_url = os.environ.get("API_URL", "")
    api_host = urlparse(api_url if "://" in api_url else f"//{api_url}").hostname
    if not api_host:
        raise ValueError("The installer requires the Opalstack API_URL environment variable.")
    api = OpalstackAPITool(
        api_host, API_BASE_URI, args.opal_token, args.opal_user, args.opal_password
    )
    appinfo = api.get(f"/app/read/{args.app_uuid}")
    appdir = f'/home/{appinfo["osuser_name"]}/apps/{appinfo["name"]}'

    # Fetch user-scoped OSVars via the API; Opalstack does not source them into the installer's process environment.
    osuser_ref = appinfo.get("osuser")
    osuser_id = osuser_ref.get("id") if isinstance(osuser_ref, dict) else osuser_ref
    osvars = fetch_osvars_for_osuser(api, osuser_id) if osuser_id else {}
    logging.info(
        f'Fetched {len(osvars)} OSVars for osuser {appinfo["osuser_name"]}: {sorted(osvars.keys())}'
    )

    app_suffix = appinfo["name"].upper()
    python_version = (
        args.python_version or osvars.get(f"PYTHON_VERSION_{app_suffix}")
        or osvars.get("PYTHON_VERSION") or os.environ.get("PYTHON_VERSION", DEFAULT_PYTHON_VERSION)
    )
    django_version = (
        args.django_version or osvars.get(f"DJANGO_VERSION_{app_suffix}")
        or osvars.get("DJANGO_VERSION") or os.environ.get("DJANGO_VERSION", DEFAULT_DJANGO_VERSION)
    )
    sqlite_prefix = args.sqlite_prefix or osvars.get(f"SQLITE_PREFIX_{app_suffix}") or os.environ.get("SQLITE_PREFIX")
    admin_uri = normalize_admin_uri(osvars.get(f"ADMIN_URI_{app_suffix}", DEFAULT_ADMIN_URI))
    osvar_project_name = osvars.get("PROJECT_NAME")
    if osvar_project_name:
        if not PROJECT_NAME_RE.match(osvar_project_name) or keyword.iskeyword(
            osvar_project_name
        ):
            sys.exit(
                f"Invalid PROJECT_NAME OSVar value: {osvar_project_name!r}"
            )
        if osvar_project_name != args.project_name:
            logging.info(
                f"Overriding project_name from PROJECT_NAME OSVar: {args.project_name!r} -> {osvar_project_name!r}"
            )
        args.project_name = osvar_project_name

    path_to_app = pathlib.Path(appdir)
    path_to_project = path_to_app / args.project_name
    path_to_python = path_to_app / "env" / "bin" / "python"
    path_to_tmp = path_to_app / "tmp"
    if path_to_project.is_symlink() or (
        path_to_project.exists()
        and (not path_to_project.is_dir() or any(path_to_project.iterdir()))
    ):
        raise FileExistsError(f"The Django project directory must be empty: {path_to_project}")
    requirement = django_requirement(django_version)
    python_executable = select_python(python_version, django_version)
    path_to_tmp.mkdir(exist_ok=True)
    CMD_ENV["TMPDIR"] = str(path_to_tmp)
    run_command([python_executable, "-m", "venv", path_to_app / "env"])

    using_postgres = all(osvars.get(name) for name in DB_ENV_VARS)
    if not using_postgres and any(osvars.get(name) for name in DB_ENV_VARS):
        missing_database_vars = [name for name in DB_ENV_VARS if not osvars.get(name)]
        raise ValueError(f"Incomplete PostgreSQL configuration. Missing OSVars: {missing_database_vars}.")
    packages = [requirement, "uWSGI", "django-axes", "django-admin-interface", "django-markdownx"]
    if using_postgres:
        packages.append("psycopg[binary]")
    build_prefix = []
    if pathlib.Path(TOOLSET_ENABLE).is_file() and shutil.which("scl", path=CMD_ENV["PATH"]):
        build_prefix = ["scl", "enable", "devtoolset-11", "--"]
    run_command([*build_prefix, path_to_python, "-m", "pip", "install", "--upgrade", *packages])
    run_command([path_to_python, "-m", "pip", "check"])
    run_command([path_to_python, "-m", "django", "--version"])

    runtime_env = (
        select_sqlite(path_to_python, sqlite_prefix)
        if sqlite_prefix or not using_postgres
        else CMD_ENV.copy()
    )
    runtime_lines = ["unset LD_LIBRARY_PATH"]
    runtime_lines.extend(f"export {name}={shlex.quote(value)}" for name, value in runtime_env.items())
    create_file(path_to_app / "runtime.env", "\n".join(runtime_lines) + "\n")

    # create project dir
    path_to_project.mkdir(exist_ok=True)
    logging.info(f"Created Django project directory {appdir}/{args.project_name}")

    # excludes the working directory from the project name's import check
    run_command(
        [path_to_python, "-I", "-m", "django", "startproject", args.project_name, path_to_project],
        env=runtime_env,
    )
    logging.info(f"Populated Django project directory {appdir}/{args.project_name}")

    # django config
    settings_path = path_to_project / args.project_name / "settings.py"

    site_domain = osvars.get(SITE_DOMAIN_ENV_VAR) or os.environ.get(SITE_DOMAIN_ENV_VAR)
    if site_domain:
        site_domain = site_domain.strip().lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", site_domain):
            raise ValueError("SITE_DOMAIN must be a hostname.")
        allowed_hosts = [site_domain]
    else:
        allowed_hosts = ["localhost", "127.0.0.1", "[::1]"]
        logging.warning("SITE_DOMAIN is unset. Only loopback hosts will be accepted.")
    rewrite_allowed_hosts_in_settings(settings_path, allowed_hosts)
    logging.info(f"Wrote ALLOWED_HOSTS = {allowed_hosts!r} into {settings_path}")

    # production default: never ship with DEBUG on
    rewrite_debug_in_settings(settings_path, False)
    logging.info(f"Wrote DEBUG = False into {settings_path}")
    configure_production_settings(settings_path, site_domain)

    # optional postgres wiring: when DB_* OSVars are present, install psycopg and rewrite DATABASES
    if using_postgres:
        new_databases = build_databases_block(
            engine=osvars.get("DB_ENGINE", DB_ENGINE_DEFAULT),
            name=osvars["DB_NAME"],
            user=osvars["DB_USER"],
            password=osvars["DB_PASS"],
            host=osvars["DB_HOST"],
            port=osvars["DB_PORT"],
        )
        rewrite_databases_in_settings(settings_path, new_databases)
        logging.info(f"Rewrote DATABASES block in {settings_path} to use PostgreSQL")
    else:
        missing_db = [k for k in DB_ENV_VARS if not osvars.get(k)]
        logging.info(f"Skipping postgres wiring; missing OSVars: {missing_db}")

    # sets the collection destination before installing the scaffold assets
    public_static = all(osvars.get(name) for name in STATIC_ENV_VARS)
    if public_static:
        static_root = osvars["STATIC_ROOT"]
        static_url = osvars["STATIC_URL"]
        rewrite_static_in_settings(settings_path, static_url, static_root)
        logging.info(
            f"Wrote STATIC_URL={static_url!r} and STATIC_ROOT={static_root!r} into {settings_path}"
        )
        os.makedirs(static_root, exist_ok=True)
    else:
        static_root = str(path_to_project / "staticfiles")
        rewrite_static_in_settings(settings_path, "/static/", static_root)
        logging.info("Collected assets will need an Opalstack static files route.")

    # optional media-files wiring: when MEDIA_* OSVars are present, point Django at the media STA app dir
    if all(osvars.get(k) for k in MEDIA_ENV_VARS):
        media_root = osvars["MEDIA_ROOT"]
        media_url = osvars["MEDIA_URL"]
        rewrite_media_in_settings(settings_path, media_url, media_root)
        logging.info(
            f"Wrote MEDIA_URL={media_url!r} and MEDIA_ROOT={media_root!r} into {settings_path}"
        )
        os.makedirs(media_root, exist_ok=True)
    else:
        missing_media = [k for k in MEDIA_ENV_VARS if not osvars.get(k)]
        logging.info(f"Skipping media-files wiring; missing OSVars: {missing_media}")

    # brute-force protection: install django-axes and wire it into settings.py
    wire_axes_in_settings(settings_path)
    logging.info(f"Wired django-axes into {settings_path}")

    if admin_uri != DEFAULT_ADMIN_URI:
        urls_path = path_to_project / args.project_name / "urls.py"
        urlconf = urls_path.read_text(encoding="utf-8")
        urls_path.write_text(rewrite_admin_route(urlconf, admin_uri), encoding="utf-8")

    # apply initial Django migrations against whichever backend settings.py now points at;
    # runs after the axes wiring so its access-attempt tables are created here too
    manage_command = [path_to_python, path_to_project / "manage.py"]
    run_command([*manage_command, "migrate", "--noinput"], env=runtime_env)
    load_theme = (
        "from admin_interface.models import Theme; "
        "from django.core.management import call_command\n"
        "if not Theme.objects.filter(name='Foundation').exists():\n"
        "    call_command('loaddata', 'admin_interface_theme_foundation.json')"
    )
    run_command([*manage_command, "shell", "-c", load_theme], env=runtime_env)
    previous_umask = os.umask(0o022) if public_static else 0o077
    try:
        run_command([*manage_command, "collectstatic", "--noinput"], env=runtime_env)
    finally:
        os.umask(previous_umask)
    run_command([*manage_command, "check", "--deploy"], env=runtime_env)

    # uwsgi config
    uwsgi_conf = UWSGI_CONF_TEMPLATE.format(
        port=appinfo["port"],
        appdir=appdir,
        osuser_name=appinfo["osuser_name"],
        app_name=appinfo["name"],
        project_name=args.project_name,
    )
    create_file(path_to_app / "uwsgi.ini", uwsgi_conf, perms=0o600)

    # start script
    start_script = START_SCRIPT_TEMPLATE.format(
        appdir=appdir,
        osuser_name=appinfo["osuser_name"],
        app_name=appinfo["name"],
    )
    create_file(path_to_app / "start", start_script, perms=0o700)

    # stop script
    stop_script = STOP_SCRIPT_TEMPLATE.format(
        appdir=appdir,
        osuser_name=appinfo["osuser_name"],
    )
    create_file(path_to_app / "stop", stop_script, perms=0o700)

    # cron
    m = random.randint(0, 9)
    croncmd = f"0{m},1{m},2{m},3{m},4{m},5{m} * * * * {appdir}/start > /dev/null 2>&1"

    # make README
    readme = README_TEMPLATE.format(appdir=appdir, project_name=args.project_name)
    create_file(path_to_app / "README", readme)

    # start it
    run_command([path_to_app / "start"])
    add_cronjob(croncmd)

    # finished, push a notice with credentials
    payload = json.dumps([{"id": args.app_uuid}])
    api.post("/app/installed/", payload)

    logging.info(f"Completed installation of Django app {args.app_name}")


if __name__ == "__main__":
    main()
