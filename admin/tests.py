import asyncio
import json
import os
import re
import stat
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from email import message_from_string
from types import SimpleNamespace
from unittest.mock import MagicMock

import git
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, insert, select
from sqlalchemy.ext.asyncio import create_async_engine
import pytest

# Set test DB.
if os.environ.get("ADMIN_DB_NAME") is None:
    os.environ["ADMIN_DB_NAME"] = "test_admin"

from admin import utils, views
from admin.app import exception_handler, init_cache
from admin.models import APIKey, Base, hash_password, JenkinsBuild, Repo, User
from admin.views import app
from admin.settings import get_env_var

test_username = "test_user_1"
test_password = os.urandom(16).hex()
app.config["WTF_CSRF_ENABLED"] = False
DB_URL = "postgresql+asyncpg://{}:{}@{}:5432/{}".format(
    get_env_var("DB_USER", "admin_admin"),
    get_env_var("DB_PASSWORD", "admin_admin_pasWQ27$"),
    get_env_var("DB_HOST", "127.0.0.1"),
    get_env_var("DB_NAME", "test_admin"),
)


def _test_page(url: str) -> None:
    """Test given page that should be not accessible for anonymous."""

    # Anonymous user - redirect to login page.
    request, response = app.test_client.get(url, allow_redirects=False)
    assert response.status == 302
    assert response.headers["Location"] == "/login"
    assert request.ctx.session.get("user") is None

    # Login.
    credentials = {"username": test_username, "password": test_password}
    request, response = app.test_client.post("/login", data=credentials, allow_redirects=False)
    session_cookie = response.cookies["session"]

    # Check as logged user.
    request, response = app.test_client.get(url, cookies={"session": session_cookie}, timeout=30)
    assert response.status == 200


async def _create_tables() -> None:
    engine = create_async_engine(DB_URL)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

        # Add test user.
        await conn.execute(
            insert(User).values(
                {
                    "username": test_username,
                    "email": "test@test.com",
                    "password": hash_password(test_password),
                }
            )
        )
        await conn.commit()

    await engine.dispose()


async def _drop_tables() -> None:
    engine = create_async_engine(DB_URL)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

    await engine.dispose()


@pytest.fixture
def setup(monkeypatch):
    """Create test databases and tables for tests and drop them after."""
    _fake_cache(monkeypatch)
    monkeypatch.setattr(utils, "SUPERVISOR_STATUS_CMD", "true")  # Prints nothing; the real one must not be asked.
    # A plain fixture: the tests are not async, and an async fixture would need a pytest plugin to run it.
    asyncio.run(_create_tables())
    yield
    asyncio.run(_drop_tables())


def test_home_page(setup):
    # Anonymous user - redirect to login page.
    _test_page("/")


def test_metrics_page(setup):
    _test_page("/metrics")


def test_logs_page(setup):
    _test_page("/logs")


def test_login_page(setup):
    # Anonymous user - redirect to login page.
    _, response = app.test_client.get("/login")
    assert response.status == 200

    # Login with invalid credentials.
    for username, password in (
        ("wrong", "wrong"),
        (test_username, "wrong"),
        ("wrong", test_password),
    ):
        credentials = {"username": username, "password": password}
        request, response = app.test_client.post("/login", data=credentials, allow_redirects=False)
        assert response.status == 200
        assert request.ctx.session.get("user") is None

    # Login test user.
    credentials = {"username": test_username, "password": test_password}
    request, response = app.test_client.post("/login", data=credentials, allow_redirects=False)
    assert response.status == 302
    assert request.ctx.session.get("user", {}).get("username") == test_username

    session_cookie = response.cookies["session"]

    # Try to open login page again.
    _, response = app.test_client.get("/login", allow_redirects=False, cookies={"session": session_cookie})
    assert response.status == 302
    assert response.headers["Location"] == "/"
    assert request.ctx.session.get("user") is not None

    # Logout is POST-only.
    _, response = app.test_client.get("/logout", allow_redirects=False)
    assert response.status == 405
    cookies = {"session": session_cookie}
    request, response = app.test_client.post("/logout", allow_redirects=False, cookies=cookies)
    assert response.status == 302
    assert response.headers["Location"] == "/login"
    assert request.ctx.session.get("user") is None

    # The old cookie no longer opens anything.
    _, response = app.test_client.get("/", allow_redirects=False, cookies=cookies)
    assert response.status == 302
    assert response.headers["Location"] == "/login"


def test_about_page(setup):
    _, response = app.test_client.get("/about")
    assert response.status == 200


def test_404_page(setup):
    _, response = app.test_client.get("/this-page-doesnt-exist")
    assert response.status == 404


def test_requirement_regex_keeps_extras_out_of_pypi_name():
    match = utils.REQUIREMENT_RE.match("uvicorn[standard]==0.40.0")
    assert (match["name"], match["extras"], match["version"]) == ("uvicorn", "[standard]", "0.40.0")
    assert utils.REQUIREMENT_RE.match("Sanic-Cors==2.2.0")["name"] == "Sanic-Cors"
    for line in ("--extra-index-url https://download.pytorch.org/whl/cpu", "pkg>=1.0", "pkg @ git+https://x", ""):
        assert utils.REQUIREMENT_RE.match(line) is None


def test_format_requirement():
    assert utils.format_requirement("uvicorn[standard]", "0.40.0", "0.54.0") == "uvicorn[standard]==0.54.0"
    assert utils.format_requirement("celery", "5.6.3", None) == "celery==5.6.3"
    raw = "--extra-index-url https://download.pytorch.org/whl/cpu"
    assert utils.format_requirement(raw, None, None) == raw


def test_count_pylint_violations(tmp_path):
    report = tmp_path / "pylint.report"
    report.write_text(
        "************* Module run\n"
        "run.py:1:0: C0114: Missing module docstring (missing-module-docstring)\n"
        "tool/utils.py:10: [E1121(too-many-function-args), check_news] Too many positional arguments\n"
        ".pylintrc:1: [E0015(unrecognized-option), ] Unrecognized option found: cache-size\n"
        "Your code has been rated at 8.12/10 (previous run: 8.12/10, +0.00)\n"
    )
    assert utils.count_violations(str(report), utils.PYLINT_VIOLATION_RE) == 2

    report.write_text("Your code has been rated at 10.00/10\n")
    assert utils.count_violations(str(report), utils.PYLINT_VIOLATION_RE) == 0


def test_count_pep8_violations(tmp_path):
    report = tmp_path / "pep8.report"
    report.write_text(
        "./api/tests.py:33:1: E402 module level import not at top of file\n"
        "tool/context_processors.py:20:25: W503 line break before binary operator\n"
    )
    assert utils.count_violations(str(report), utils.PEP8_VIOLATION_RE) == 2

    report.write_text("")  # pycodestyle prints nothing when the code is clean.
    assert utils.count_violations(str(report), utils.PEP8_VIOLATION_RE) == 0


async def _save_build(status: str) -> list:
    engine = create_async_engine(DB_URL)
    await utils.save_build_info(engine, "Jess_blog", 7, status)
    async with engine.connect() as conn:
        builds = (await conn.execute(select(JenkinsBuild))).fetchall()
    await engine.dispose()
    return builds


async def _add_repo() -> None:
    engine = create_async_engine(DB_URL)
    async with engine.begin() as conn:
        await conn.execute(insert(Repo).values({"title": "Jess blog", "name": "jess-blog"}))
    await engine.dispose()


@pytest.fixture
def reports(setup, tmp_path, monkeypatch):
    """The reports folder of Jenkins build 7 of Jess blog."""

    async def is_black(site):
        return ""

    folder = tmp_path / "workspace" / "Jess_blog" / "reports"
    folder.mkdir(parents=True)
    build = tmp_path / "jobs" / "Jess_blog" / "builds" / "7"
    build.mkdir(parents=True)
    (build / "changelog.xml").write_text("commit abc123\n    Fix things\n")
    monkeypatch.setattr(utils, "JENKINS_HOME", str(tmp_path))
    monkeypatch.setattr(utils, "check_black_status", is_black)
    asyncio.run(_add_repo())

    return folder


def test_save_build_info_tells_a_missing_linter_from_no_violations(reports):
    asyncio.run(_save_build("STARTED"))

    for pep8, pylint, expected in (
        ("/tmp/jenkins17.sh: 21: pycodestyle: not found\n", "xargs: pylint: No such file or directory\n", (None, None)),
        ("", "Your code has been rated at 10.00/10\n", (0, 0)),
        ("", "run.py:1:0: C0114: Missing module docstring (missing-module-docstring)\n", (0, 1)),
    ):
        (reports / "pep8.report").write_text(pep8)
        (reports / "pylint.report").write_text(pylint)
        (saved,) = asyncio.run(_save_build("SUCCESS"))
        assert (saved.pep8_violations, saved.pylint_violations) == expected
        assert (saved.status.value, saved.commit, saved.commit_message) == ("SUCCESS", "abc123", "Fix things")

    # A job without linters writes no reports; the build must still be saved.
    (reports / "pep8.report").unlink()
    (reports / "pylint.report").unlink()
    (saved,) = asyncio.run(_save_build("SUCCESS"))
    assert (saved.pep8_violations, saved.pylint_violations) == (None, None)


@pytest.mark.parametrize("status", ["SUCCESS", "FAILURE"])
def test_save_build_info_keeps_a_build_whose_start_was_lost(reports, status):
    (saved,) = asyncio.run(_save_build(status))

    assert (saved.number, saved.status.value) == (7, status)
    assert saved.started == saved.finished


async def _add_api_key(prefix: str = "testtest", **values) -> str:
    key = os.urandom(16).hex()
    engine = create_async_engine(DB_URL)
    async with engine.begin() as conn:
        user_id = (await conn.execute(select(User.id))).scalar_one()
        await conn.execute(
            insert(APIKey).values(
                user_id=user_id, prefix=prefix, hashed_key=hash_password(key), name="Jenkins", **values
            )
        )
    await engine.dispose()
    return f"{prefix}.{key}"


async def _get_builds() -> list:
    engine = create_async_engine(DB_URL)
    async with engine.connect() as conn:
        builds = (await conn.execute(select(JenkinsBuild))).fetchall()
    await engine.dispose()
    return [(build.number, build.status.value) for build in builds]


def test_build_api_answers_201_only_when_the_build_is_saved(reports):
    key = asyncio.run(_add_api_key())

    def post(build: str, token: str = key) -> int:
        _, response = app.test_client.post(f"/api/build/{build}", headers={"Authorization": token})
        return response.status

    assert post("Jess_blog/7/STARTED") == 201
    assert asyncio.run(_get_builds()) == [(7, "STARTED")]
    assert post("Jess_blog/7/SUCCESS") == 201
    assert asyncio.run(_get_builds()) == [(7, "SUCCESS")]

    assert post("Jess_blog/8/STARTED", "testtest.wrong") == 403
    assert post("Jess_blog/8/BANANA") == 400
    assert post("VR_Boxing/8/STARTED") == 404
    assert post("Jess_blog/7/STARTED") == 500  # Already there.
    assert post("Jess_blog/8/SUCCESS") == 500  # Jenkins has no such build.
    assert asyncio.run(_get_builds()) == [(7, "SUCCESS")]


def test_build_api_rejects_revoked_and_expired_keys(setup):
    day = timedelta(days=1)
    for prefix, values, expected in (
        ("currentk", {"expiry_date": datetime.now() + day}, 404),  # Accepted: the answer is about the unknown app.
        ("expiredk", {"expiry_date": datetime.now() - day}, 403),
        ("revokedk", {"revoked": True}, 403),
    ):
        key = asyncio.run(_add_api_key(prefix, **values))
        _, response = app.test_client.post("/api/build/Nope/1/STARTED", headers={"Authorization": key})
        assert (prefix, response.status) == (prefix, expected)


def test_database_connections_survive_a_postgres_restart():
    async def query_after_losing_the_connection():
        await init_cache(app)
        engine = app.ctx.engine
        async with engine.connect() as conn:
            pid = (await conn.execute(select(func.pg_backend_pid()))).scalar_one()

        other = create_async_engine(DB_URL)
        async with other.connect() as conn:
            assert (await conn.execute(select(func.pg_terminate_backend(pid, 5000)))).scalar_one()
        await other.dispose()

        async with engine.connect() as conn:
            assert (await conn.execute(select(func.pg_backend_pid()))).scalar_one() != pid
        await engine.dispose()
        await app.ctx.redis.close()

    asyncio.run(query_after_losing_the_connection())


def test_redis_errors_are_logged_and_answered_with_500(monkeypatch):
    logged = []
    monkeypatch.setattr("admin.app.logger", SimpleNamespace(exception=logged.append))
    error = RedisConnectionError("Too many connections")

    response = asyncio.run(exception_handler(SimpleNamespace(path="/api/build/Admin/1/STARTED"), error))

    assert response.status == 500
    assert json.loads(response.body) == {"error": "Too many connections"}
    assert logged == [error]


class _NpmSession:
    """Stands in for aiohttp's session: records the URLs and answers each with the same latest version."""

    def __init__(self, latest: str):
        self.latest = latest
        self.requested = []

    def get(self, url):
        self.requested.append(url)
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def json(self):
        return {"version": self.latest}


def test_get_npm_version_asks_only_for_the_latest_release():
    session = _NpmSession("9.6.0")

    # __wrapped__ skips the Redis cache.
    result = asyncio.run(utils.get_npm_version.__wrapped__("@mui/material", "6.4.8", session))

    assert result == ("@mui/material", "6.4.8", "9.6.0")
    assert session.requested == ["https://registry.npmjs.org/@mui/material/latest"]


class _FakeRedis(dict):
    def __init__(self):
        super().__init__()
        self.expiry = {}

    async def get(self, key):
        return super().get(key)

    async def set(self, key, value, ex=None):
        self[key] = value
        self.expiry[key] = ex


def _fake_cache(monkeypatch) -> None:
    """Keep cached() away from the real Redis: Jenkins runs these tests next to the live dashboard, which uses it."""
    monkeypatch.setattr(utils, "app", SimpleNamespace(ctx=SimpleNamespace(redis=_FakeRedis())))


def test_pypi_answers_are_kept_for_an_hour_but_errors_are_not(monkeypatch):
    _fake_cache(monkeypatch)
    pypi = _FakePyPI()
    pypi.latest = {}

    def check(line):
        return list(asyncio.run(utils.get_pypi_version(line, pypi)))

    assert check("celery==5.6.3") == ["celery", "5.6.3", None]  # PyPI does not answer.
    pypi.latest = {"celery": "5.7.0"}
    assert check("celery==5.6.3") == ["celery", "5.6.3", "5.7.0"]

    pypi.latest = {"celery": "5.8.0"}
    assert check("celery[redis]==5.6.3") == ["celery[redis]", "5.6.3", "5.7.0"]  # Kept.
    # A pin just raised by hand is looked up again; the kept answer would offer a downgrade.
    assert check("celery==5.8.0") == ["celery", "5.8.0", "5.8.0"]
    assert list(utils.app.ctx.redis.expiry.values()) == [3600, 3600]


def test_get_npm_version_does_not_mix_up_versions_of_different_apps(monkeypatch):
    _fake_cache(monkeypatch)
    session = _NpmSession("4.0.0")

    async def check(version):
        return list(await utils.get_npm_version("jquery", version, session))

    assert asyncio.run(check("3.6.1")) == ["jquery", "3.6.1", "4.0.0"]
    assert asyncio.run(check("3.7.1")) == ["jquery", "3.7.1", "4.0.0"]
    assert len(session.requested) == 2

    # The same version again comes from the cache.
    assert asyncio.run(check("3.7.1")) == ["jquery", "3.7.1", "4.0.0"]
    assert len(session.requested) == 2


def test_get_npm_status_reads_package_json_from_frontend_or_static(tmp_path, monkeypatch):
    for path, package in (
        ("new_app/frontend", "react"),
        ("old_app/static", "jquery"),
        ("both/frontend", "react"),
        ("both/static", "jquery"),
    ):
        (tmp_path / path).mkdir(parents=True)
        (tmp_path / path / "package.json").write_text(json.dumps({"dependencies": {package: "^1.0.0"}}))
    (tmp_path / "no_frontend").mkdir()

    async def get_npm_version(package, current_version, _session):
        return package, current_version, "2.0.0"

    monkeypatch.setattr(utils, "REPO_PREFIX", f"{tmp_path}/")
    monkeypatch.setattr(utils, "get_npm_version", get_npm_version)

    assert asyncio.run(utils.get_npm_status("New App", True)) == [("react", "1.0.0", "2.0.0")]
    assert asyncio.run(utils.get_npm_status("Old App", True)) == [("jquery", "1.0.0", "2.0.0")]
    assert asyncio.run(utils.get_npm_status("Both", True)) == [("react", "1.0.0", "2.0.0")]
    with pytest.raises(FileNotFoundError):
        asyncio.run(utils.get_npm_status("No frontend", True))


def test_check_requirements_installable_raises_on_pip_failure(tmp_path, monkeypatch):
    site = tmp_path / "sites" / "demo"
    site.mkdir(parents=True)
    pip = tmp_path / "env" / "demo" / "bin" / "pip"
    pip.parent.mkdir(parents=True)
    pip.write_text("#!/bin/sh\necho 'ResolutionImpossible' >&2\nexit 1\n")
    pip.chmod(0o755)
    monkeypatch.setattr(utils, "ENV_FOLDER", str(tmp_path / "env"))

    with pytest.raises(RuntimeError, match="ResolutionImpossible"):
        asyncio.run(utils.check_requirements_installable(str(site)))

    pip.write_text("#!/bin/sh\nexit 0\n")
    asyncio.run(utils.check_requirements_installable(str(site)))


def test_check_requirements_installable_clones_outside_the_site_env(tmp_path, monkeypatch):
    site = tmp_path / "sites" / "demo"
    site.mkdir(parents=True)
    env = tmp_path / "env" / "demo"
    (env / "bin").mkdir(parents=True)
    pip = env / "bin" / "pip"
    # Like real pip, clone editable requirements into --src (default: src/ in the env) even on a dry run.
    pip.write_text(
        "#!/bin/sh\n"
        f"src={env}/src\n"
        'while [ $# -gt 0 ]; do [ "$1" = --src ] && src=$2; shift; done\n'
        'mkdir -p "$src/django-jenkins"\n'
        f'echo "$src" > {tmp_path}/src_used\n'
    )
    pip.chmod(0o755)
    monkeypatch.setattr(utils, "ENV_FOLDER", str(tmp_path / "env"))

    asyncio.run(utils.check_requirements_installable(str(site)))

    assert not (env / "src").exists()
    assert not os.path.exists((tmp_path / "src_used").read_text().strip())


def test_update_requirements_restores_files_when_not_installable(tmp_path, monkeypatch):
    originals = {
        "requirements.txt": "celery==5.6.3\npython-dateutil==4.0.0\n",
        "requirements-dev.txt": "pytest==9.2.0\n",
    }
    for name, content in originals.items():
        (tmp_path / name).write_text(content)

    async def fake_status(folder, file_name, show_only_outdated=False):
        if file_name == "requirements.txt":
            return [("celery", "5.6.3", "5.7.0"), ("python-dateutil", "4.0.0", "4.0.0")]
        return [("pytest", "9.2.0", "9.2.0")]

    async def not_installable(folder):
        raise RuntimeError("conflict")

    def must_not_push(*args):
        raise AssertionError("nothing may be committed when requirements do not install")

    monkeypatch.setattr(utils, "repo_to_folder", lambda name: str(tmp_path))
    monkeypatch.setattr(utils, "sync_with_remote", lambda folder: None)
    monkeypatch.setattr(utils, "get_requirements_status", fake_status)
    monkeypatch.setattr(utils, "check_requirements_installable", not_installable)
    monkeypatch.setattr(utils, "update_remote", must_not_push)

    with pytest.raises(RuntimeError, match="conflict"):
        asyncio.run(utils.update_requirements("Demo"))

    for name, content in originals.items():
        assert (tmp_path / name).read_text() == content


def _git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_update_remote_pushes_every_remote_and_keeps_objects_group_writable(tmp_path):
    for name in ("origin", "github"):
        _git("init", "--bare", "-b", "main", str(tmp_path / f"{name}.git"), cwd=tmp_path)
    work = tmp_path / "work"
    _git("init", "-b", "main", str(work), cwd=tmp_path)
    for args in (
        ("config", "user.email", "t@t"),
        ("config", "user.name", "t"),
        ("config", "core.sharedRepository", "group"),
        ("remote", "add", "origin", str(tmp_path / "origin.git")),
        ("remote", "add", "github", str(tmp_path / "github.git")),
    ):
        _git(*args, cwd=work)
    (work / "requirements.txt").write_text("celery==5.7.0\n")
    (work / ".gitignore").write_text("package-lock.json\n")
    (work / "package-lock.json").write_text("{}\n")

    utils.update_remote(
        str(work), ["requirements.txt", "package-lock.json", "missing.txt"], "Updated requirements.txt (automatically)"
    )

    head = git.Repo(work).head.commit.hexsha
    for name in ("origin", "github"):
        assert git.Repo(tmp_path / f"{name}.git").commit("main").hexsha == head
    object_dirs = [p for p in (work / ".git" / "objects").iterdir() if len(p.name) == 2]
    assert object_dirs and all(p.stat().st_mode & stat.S_IWGRP for p in object_dirs)
    assert git.Repo(work).git.ls_files().splitlines() == ["requirements.txt"]


def test_update_remote_raises_when_push_fails(tmp_path):
    work = tmp_path / "work"
    _git("init", "-b", "main", str(work), cwd=tmp_path)
    _git("config", "user.email", "t@t", cwd=work)
    _git("config", "user.name", "t", cwd=work)
    _git("remote", "add", "origin", str(tmp_path / "missing.git"), cwd=work)
    (work / "requirements.txt").write_text("celery==5.7.0\n")

    with pytest.raises(git.GitCommandError):
        utils.update_remote(str(work), ["requirements.txt"], "msg")


class _FakePyPI:
    """Stands in for aiohttp's ClientSession and knows the latest version of three packages."""

    latest = {"celery": "5.7.0", "sqlalchemy": "2.1.10", "pytest": "9.2.0"}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    @asynccontextmanager
    async def get(self, url):
        version = self.latest[url.removeprefix("https://pypi.org/pypi/").removesuffix("/json")]

        async def json_body():
            return {"info": {"version": version}}

        yield SimpleNamespace(json=json_body)


REQUIREMENTS = """celery==5.6.3
python-dateutil==2.9.0.post0  # held: celery requires exactly this
-e git+https://example.com/django-jenkins.git#egg=django-jenkins
sqlalchemy[asyncio]==2.1.9
"""


@pytest.fixture
def demo_app(tmp_path, monkeypatch):
    """The checkout of an app called Demo, with two remotes. Only PyPI, Redis and the app's pip are fake."""
    work = tmp_path / "sites" / "demo"
    for name in ("origin", "github"):
        _git("init", "--bare", "-b", "main", str(tmp_path / f"{name}.git"), cwd=tmp_path)
    _git("init", "-b", "main", str(work), cwd=tmp_path)
    (work / "requirements.txt").write_text(REQUIREMENTS)
    (work / "requirements-dev.txt").write_text("pytest==9.2.0\n")
    for args in (
        ("config", "user.email", "t@t"),
        ("config", "user.name", "t"),
        ("remote", "add", "origin", str(tmp_path / "origin.git")),
        ("remote", "add", "github", str(tmp_path / "github.git")),
        ("add", "."),
        ("commit", "-m", "first"),
        ("push", "origin", "main"),
        ("push", "github", "main"),
    ):
        _git(*args, cwd=work)

    pip = tmp_path / "env" / "demo" / "bin" / "pip"
    pip.parent.mkdir(parents=True)
    pip.write_text(f"#!/bin/sh\ncat requirements.txt > {tmp_path}/checked_by_pip\n")
    pip.chmod(0o755)

    monkeypatch.setattr(utils, "REPO_PREFIX", f"{tmp_path}/sites/")
    monkeypatch.setattr(utils, "ENV_FOLDER", str(tmp_path / "env"))
    monkeypatch.setattr(utils, "ClientSession", _FakePyPI)
    _fake_cache(monkeypatch)

    return work


def _push_from_another_clone(tmp_path):
    """Push a commit to origin that the app's checkout does not have yet; return its hash."""
    other = tmp_path / "other"
    _git("clone", str(tmp_path / "origin.git"), str(other), cwd=tmp_path)
    _git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "--allow-empty", "-m", "from the Mac", cwd=other)
    _git("push", "origin", "main", cwd=other)
    return git.Repo(other).head.commit.hexsha


def test_update_requirements_bumps_pins_commits_and_pushes(demo_app, tmp_path):
    upstream = _push_from_another_clone(tmp_path)

    asyncio.run(utils.update_requirements("Demo"))

    # Held, editable and unpinned lines stay as they are.
    updated = REQUIREMENTS.replace("5.6.3", "5.7.0").replace("2.1.9", "2.1.10")
    assert (demo_app / "requirements.txt").read_text() == updated
    assert (tmp_path / "checked_by_pip").read_text() == updated

    repo = git.Repo(demo_app)
    commit = repo.head.commit
    assert commit.message.strip() == (
        "Updated requirements.txt (automatically)\ncelery: 5.6.3->5.7.0, sqlalchemy[asyncio]: 2.1.9->2.1.10"
    )
    assert [parent.hexsha for parent in commit.parents] == [upstream]
    assert list(commit.stats.files) == ["requirements.txt"]
    assert not repo.is_dirty(untracked_files=True)
    for name in ("origin", "github"):
        assert git.Repo(tmp_path / f"{name}.git").commit("main") == commit


def test_update_requirements_updates_only_the_selected_packages(demo_app):
    asyncio.run(utils.update_requirements("Demo", {"celery"}))

    assert (demo_app / "requirements.txt").read_text() == REQUIREMENTS.replace("5.6.3", "5.7.0")
    assert git.Repo(demo_app).head.commit.message.strip().endswith("\ncelery: 5.6.3->5.7.0")


def test_update_requirements_changes_nothing_when_up_to_date(demo_app, tmp_path, monkeypatch):
    monkeypatch.setattr(_FakePyPI, "latest", {"celery": "5.6.3", "sqlalchemy": "2.1.9", "pytest": "9.2.0"})
    head = git.Repo(demo_app).head.commit

    asyncio.run(utils.update_requirements("Demo"))

    assert git.Repo(demo_app).head.commit == head
    assert not git.Repo(demo_app).is_dirty(untracked_files=True)
    assert not (tmp_path / "checked_by_pip").exists()


def test_update_requirements_refuses_a_diverged_checkout(demo_app, tmp_path):
    upstream = _push_from_another_clone(tmp_path)
    _git("commit", "--allow-empty", "-m", "made on the server", cwd=demo_app)

    with pytest.raises(git.GitCommandError):
        asyncio.run(utils.update_requirements("Demo"))

    assert (demo_app / "requirements.txt").read_text() == REQUIREMENTS
    assert git.Repo(tmp_path / "origin.git").commit("main").hexsha == upstream


def _record_updates(monkeypatch) -> list:
    """Replace everything that updates an app; return the list the calls are recorded in."""
    calls = []
    for name in ("update_requirements", "make_code_black", "update_frontend"):

        async def record(*args, _name=name):
            calls.append((_name, *args))

        monkeypatch.setattr(views, name, record)

    return calls


def _login(**kwargs) -> dict:
    credentials = {"username": test_username, "password": test_password}
    _, response = app.test_client.post("/login", data=credentials, allow_redirects=False, **kwargs)
    return {"session": response.cookies["session"]}


def test_every_route_needs_a_login_except_the_public_ones(setup, monkeypatch):
    calls = _record_updates(monkeypatch)
    public = {"about_page", "logout_page", "LoginView", "static", "build_api"}  # build_api needs an API key instead.
    checked = set()

    for route in list(app.router.routes):
        if route.name.removeprefix("admin.") in public:
            continue
        url = "/" + re.sub("<.*?>", "x", route.path)
        for method in route.methods:
            _, response = getattr(app.test_client, method.lower())(url, allow_redirects=False)
            answer = (response.status, response.headers.get("Location"))
            assert (method, url, answer) == (method, url, (302, "/login"))
            checked.add((method, url))

    assert {("POST", "/"), ("POST", "/sites/x/update"), ("GET", "/sites/x"), ("GET", "/sites/x/x")} <= checked
    assert calls == []


def test_login_replaces_the_session_id(setup):
    # Someone else may know an id from before the login.
    assert _login(cookies={"session": "known-before"})["session"] != "known-before"


def test_session_cookie_is_protected_in_production(setup, monkeypatch):
    monkeypatch.setitem(app.config, "DEBUG", False)
    credentials = {"username": test_username, "password": test_password}

    _, response = app.test_client.post("/login", data=credentials, allow_redirects=False)

    cookie, *attributes = response.headers["Set-Cookie"].split("; ")
    assert cookie.startswith("__Host-session=")
    assert {"Path=/", "HttpOnly", "Secure", "SameSite=Strict"} <= set(attributes)


@pytest.fixture
def demo_page(setup, demo_app, tmp_path, monkeypatch) -> dict:
    """Put the demo app on the dashboard, with a build, a virtualenv and a log; return the cookies of a login."""

    async def add_rows():
        engine = create_async_engine(DB_URL)
        async with engine.begin() as conn:
            # Nothing listens on port 1, so the status check fails at once without leaving this machine.
            demo = insert(Repo).values(title="Demo", name="demo", url="http://127.0.0.1:1", processes=[True])
            site_id = (await conn.execute(demo.returning(Repo.id))).scalar_one()
            await conn.execute(insert(JenkinsBuild).values(site_id=site_id, number=7, status="SUCCESS"))
        await engine.dispose()

    asyncio.run(add_rows())
    (tmp_path / "env" / "demo" / "bin" / "python3.13").touch()
    logs = tmp_path / "log" / "demo"
    logs.mkdir(parents=True)
    (logs / "error.log").write_text("something broke\n")
    (logs / "notes.txt").write_text("private\n")
    (tmp_path / "log" / "other.log").write_text("private\n")
    monkeypatch.setattr(views, "LOG_FOLDER", str(tmp_path / "log"))
    monkeypatch.setattr(utils, "SUPERVISOR_STATUS_CMD", "echo 'demo   RUNNING   pid 1, uptime 0:01:00'")

    return _login()


def test_home_page_lists_an_app(demo_page):
    _, response = app.test_client.get("/", cookies=demo_page)

    assert response.status == 200
    for text in ('name="backend__Demo"', "/sites/Demo/error.log", 'title="RUNNING"', "3.13"):
        assert text in response.text


def test_supervisor_is_asked_once_and_each_log_gets_its_own_status(tmp_path, monkeypatch):
    _fake_cache(monkeypatch)
    calls, output = tmp_path / "calls", tmp_path / "output"
    output.write_text(
        "demo                             RUNNING   pid 1112848, uptime 10:03:16\n"
        "demo_celery                      FATAL     Exited too quickly (process log may have details)\n"
        "synergy                          STOPPED   Dec 26 08:00 AM\n"
    )
    monkeypatch.setattr(utils, "SUPERVISOR_STATUS_CMD", f"echo asked >> {calls}; cat {output}")

    asyncio.run(utils.get_supervisor_statuses())
    statuses = asyncio.run(utils.get_supervisor_statuses())  # From the cache.

    assert calls.read_text() == "asked\n"
    assert dict(utils.get_log_files(SimpleNamespace(title="Demo", processes=[True] * 3), statuses)) == {
        "error.log": "RUNNING",
        "out.log": "RUNNING",
        "worker.log": "FATAL",
        "beat.log": "NOT FOUND",
    }


def test_supervisor_errors_are_logged(monkeypatch):
    logged = []
    monkeypatch.setattr(utils, "logger", SimpleNamespace(warning=logged.append))

    for command in (
        "echo 'demo   STOPPED   Dec 26 08:00 AM'; exit 3",  # Not an error: supervisor answered.
        "echo 'unix:///var/run/supervisor.sock no such file'; exit 4",
        "echo 'supervisorctl: not found' >&2; exit 127",
    ):
        _fake_cache(monkeypatch)
        monkeypatch.setattr(utils, "SUPERVISOR_STATUS_CMD", command)
        asyncio.run(utils.get_supervisor_statuses())

    assert logged == [
        "Error getting supervisor status: unix:///var/run/supervisor.sock no such file\n",
        "Error getting supervisor status: supervisorctl: not found\n",
    ]


def test_app_page_shows_outdated_packages(demo_page):
    _, response = app.test_client.get("/sites/Demo", cookies=demo_page)

    assert response.status == 200
    for text in ('name="celery"', "5.6.3", "5.7.0", 'title="RUNNING"'):
        assert text in response.text

    _, response = app.test_client.get("/sites/Unknown", cookies=demo_page)
    assert response.status == 404


def test_pages_do_not_ask_the_metadata_service(demo_page, monkeypatch):
    asked = []
    monkeypatch.setattr("admin.settings.requests.get", lambda url, **_: asked.append(url))

    for url in ("/", "/sites/Demo", "/sites/Demo/error.log", "/logs", "/metrics", "/api/available_updates/Demo"):
        _, response = app.test_client.get(url, cookies=demo_page)
        assert (url, response.status, asked) == (url, 200, [])


def test_log_page_serves_only_logs_of_the_app(demo_page):
    for name, expected in (("error.log", 200), ("notes.txt", 403), ("..%2Fother.log", 404), ("missing.log", 404)):
        _, response = app.test_client.get(f"/sites/Demo/{name}", cookies=demo_page)
        assert (name, response.status) == (name, expected)
        assert ("something broke" in response.text) == (name == "error.log")
        assert "private" not in response.text


def test_update_lookups_list_outdated_packages(demo_page, demo_app, monkeypatch):
    def get(kind):
        _, response = app.test_client.get(f"/api/{kind}/Demo", cookies=demo_page)
        assert response.status == 200
        return response.json

    outdated = [["celery", "5.6.3", "5.7.0"], ["sqlalchemy[asyncio]", "2.1.9", "2.1.10"]]
    assert get("available_updates") == {"requirements.txt": outdated}
    assert get("frontend_updates") == []  # No package.json.

    async def get_npm_version(package, current_version, _session):
        return package, current_version, "2.0.0"

    monkeypatch.setattr(utils, "get_npm_version", get_npm_version)
    (demo_app / "static").mkdir()
    (demo_app / "static" / "package.json").write_text('{"dependencies": {"react": "^1.0.0", "vite": "2.0.0"}}')
    assert get("frontend_updates") == [["react", "1.0.0", "2.0.0"]]


def test_home_page_updates_only_the_ticked_apps(setup, monkeypatch):
    calls = _record_updates(monkeypatch)
    form = {"backend__Coding Interview Questions": "on", "backend__Chat": "on", "black__Chat": "on"}

    # Anonymous user - redirect to login page.
    _, response = app.test_client.post("/", data=form, allow_redirects=False)
    assert (response.status, response.headers["Location"], calls) == (302, "/login", [])

    cookies = _login()
    _, response = app.test_client.post("/", data=form, cookies=cookies, allow_redirects=False)
    assert (response.status, response.headers["Location"]) == (302, "/")
    assert sorted(calls) == [
        ("make_code_black", "Chat"),
        ("update_requirements", "Chat"),
        ("update_requirements", "Coding Interview Questions"),
    ]


def test_site_page_updates_only_the_ticked_packages(setup, monkeypatch):
    calls = _record_updates(monkeypatch)

    _, response = app.test_client.post(
        "/sites/Chat/update", data={"celery": "on", "redis": "on"}, cookies=_login(), allow_redirects=False
    )

    assert (response.status, response.headers["Location"]) == (302, "/sites/Chat")
    assert calls == [("update_requirements", "Chat", {"celery", "redis"})]


def test_updates_need_a_csrf_token(setup, monkeypatch):
    calls = _record_updates(monkeypatch)
    cookies = _login()
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)

    for url, form in (("/", {"backend__Chat": "on"}), ("/sites/Chat/update", {"celery": "on"})):
        _, response = app.test_client.post(url, data=form, cookies=cookies, allow_redirects=False)
        assert response.status == 403

    assert calls == []


def test_make_code_black_commits_partial_results_and_raises(tmp_path, monkeypatch):
    (tmp_path / "ugly.py").write_text("x = [1,\n  2]\n")
    locked = tmp_path / "locked.py"
    locked.write_text("y = ( 1 )\n")
    locked.chmod(0o444)
    committed = []

    monkeypatch.setattr(utils, "repo_to_folder", lambda name: str(tmp_path))
    monkeypatch.setattr(utils, "sync_with_remote", lambda folder: None)
    monkeypatch.setattr(utils, "update_remote", lambda folder, files, message: committed.extend(files))

    with pytest.raises(RuntimeError, match="locked.py"):
        asyncio.run(utils.make_code_black("Demo"))

    assert [os.path.basename(f) for f in committed] == ["ugly.py"]
    assert (tmp_path / "ugly.py").read_text() == "x = [1, 2]\n"


class _FakeSession:
    def __init__(self, repos, inserted):
        self.repos, self.inserted = repos, inserted

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def query(self, _table):
        return self

    def all(self):
        return self.repos

    def execute(self, _statement, rows):
        self.inserted.extend(rows)


class _FakeSessionmaker:
    def __init__(self, session):
        self.session = session

    def __call__(self):
        return self.session

    def begin(self):
        return self.session


def test_check_sites_survives_failures_and_saves_metrics(monkeypatch):
    import requests
    from admin import tasks

    repos = [
        SimpleNamespace(id=1, title="Up", url="https://up"),
        SimpleNamespace(id=2, title="Refused", url="https://refused"),
        SimpleNamespace(id=3, title="Broken", url="https://broken"),
        SimpleNamespace(id=4, title="No url", url=None),
    ]
    inserted, alerted = [], []
    session = _FakeSession(repos, inserted)
    monkeypatch.setattr(tasks, "Session", _FakeSessionmaker(session))

    def fake_get(url, timeout):
        assert timeout == tasks.SITE_CHECK_TIMEOUT
        if url == "https://refused":
            raise requests.ConnectionError("refused")
        status = 200 if url == "https://up" else 500
        return SimpleNamespace(status_code=status, elapsed=timedelta(milliseconds=5), content=b"x" * 2048)

    def fake_send_email(repo):
        alerted.append(repo.title)
        if repo.title == "Refused":
            raise OSError("smtp down")

    monkeypatch.setattr(tasks.requests, "get", fake_get)
    monkeypatch.setattr(tasks, "send_email", fake_send_email)

    tasks.check_sites()

    assert [m["site"] for m in inserted] == [1, 3]
    assert alerted == ["Refused", "Broken"]


def test_alert_email_names_the_site(monkeypatch):
    from admin import tasks

    smtp = MagicMock()
    monkeypatch.setattr(tasks.smtplib, "SMTP", smtp)

    tasks.send_email(SimpleNamespace(title="Demo", url="https://demo.example.com"))

    _, recipient, message = smtp.return_value.sendmail.call_args.args
    message = message_from_string(message)
    assert recipient == message["To"] == tasks.EMAIL_CONFIG["recipient"]
    assert message["Subject"] == "[ALERT] Failure of uptime check on Demo"
    html = message.get_payload()[1].get_payload(decode=True).decode()
    assert "An uptime check on Demo is failing." in html
    assert 'href="https://demo.example.com"' in html


def test_uptime_check_runs_every_hour():
    from celery.schedules import crontab
    from admin import tasks
    from admin.celery import app as celery

    (entry,) = celery.conf.beat_schedule.values()

    assert entry["task"] == tasks.check_sites.name
    assert entry["schedule"] == crontab(minute=0)


def test_api_authentication_does_not_log_in(monkeypatch):
    from sanic_session.base import SessionDict

    async def fake_authenticate(ex, token):
        return SimpleNamespace(id=1, username="jenkins") if token == "good" else None

    async def must_not_login(*args):
        raise AssertionError("API calls must not create a UI session")

    monkeypatch.setattr(utils.APIKey, "authenticate", fake_authenticate)
    monkeypatch.setattr(utils, "login", must_not_login)

    @utils.api_authentication()
    async def endpoint(request):
        return request.ctx.user

    def make_request(token):
        ctx = SimpleNamespace(conn=SimpleNamespace(execute=None), session=SessionDict(sid="s"))
        return SimpleNamespace(headers={"Authorization": token}, ctx=ctx)

    request = make_request("good")
    assert asyncio.run(endpoint(request)) == {"id": 1, "username": "jenkins"}
    assert not request.ctx.session and not request.ctx.session.modified
    assert asyncio.run(endpoint(make_request("bad"))).status == 403


def test_password_hashes_use_own_salt_and_still_verify_legacy_ones():
    from bcrypt import hashpw
    from admin import models

    legacy = hashpw(b"secret", models.SECRET_KEY.encode()).decode()
    assert models.check_password("secret", legacy)
    assert models._uses_shared_salt(legacy)

    first, second = models.hash_password("secret"), models.hash_password("secret")
    assert first != second
    assert not models._uses_shared_salt(first)
    assert models.check_password("secret", first)
    assert not models.check_password("wrong", first)
    assert not models.check_password("x" * 100, first)


def test_cross_origin_post_is_rejected():
    _, response = app.test_client.post("/", headers={"Origin": "https://other.mkeda.me"}, allow_redirects=False)
    assert response.status == 403


def test_cross_origin_check_allows_same_origin_and_null_origin():
    from admin.app import is_cross_origin_write

    host = "admin.mkeda.me"
    assert is_cross_origin_write("POST", "https://chat.mkeda.me", host)
    assert not is_cross_origin_write("POST", "https://admin.mkeda.me", host)
    assert not is_cross_origin_write("POST", "null", host)  # Sent by browsers under Referrer-Policy: no-referrer.
    assert not is_cross_origin_write("POST", None, host)
    assert not is_cross_origin_write("GET", "https://chat.mkeda.me", host)
