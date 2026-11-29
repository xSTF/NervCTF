"""
NervCTF Instance Challenge Plugin for CTFd.

Provides the "instance" challenge type which proxies instance lifecycle
management to the NervCTF remote-monitor service.

Required environment variables (set in CTFd's .env):
  NERVCTF_MONITOR_URL    — URL of the remote-monitor (e.g. http://10.0.0.1:33133)
  NERVCTF_MONITOR_TOKEN  — Admin token for the remote-monitor
"""

import json
import logging
import os
import traceback
from datetime import datetime, timezone

import requests as req_lib
from CTFd.models import (
    ChallengeFiles,
    Challenges,
    Fails,
    Flags,
    Hints,
    Solves,
    Tags,
    db,
)
from CTFd.plugins import register_plugin_assets_directory
from CTFd.plugins.challenges import CHALLENGE_CLASSES, BaseChallenge
from CTFd.utils import get_config
from CTFd.utils.decorators import authed_only
from CTFd.utils.user import get_current_team, get_current_user
from flask import Blueprint, request

logger = logging.getLogger(__name__)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _monitor():
    """Return {"url": str, "token": str} or None if not configured."""
    url = os.environ.get("NERVCTF_MONITOR_URL", "").rstrip("/")
    token = os.environ.get("NERVCTF_MONITOR_TOKEN", "")
    if url and token:
        return {"url": url, "token": token}
    return None


def _monitor_headers(m):
    return {"Authorization": f"Token {m['token']}", "Content-Type": "application/json"}


def _monitor_json(resp):
    """Parse JSON from a monitor response, raising ValueError with context on failure."""
    ct = resp.headers.get("content-type", "")
    if "application/json" not in ct:
        preview = resp.text[:300] if resp.text else "(empty)"
        raise ValueError(f"Monitor returned HTTP {resp.status_code} non-JSON ({ct!r}): {preview}")
    return resp.json()


def _is_user_mode():
    return get_config("user_mode") == "users"


def _team_id():
    """Per-player identity used throughout this plugin and sent to the monitor
    as `team_id`. In CTFd team-mode this is the player's real team id. In
    user-mode (no teams feature at all) it's the player's own user id instead,
    so instance challenges work the same way for solo players.

    The user-id fallback is gated on CTFd's actual `user_mode` config, not on
    `get_current_team()` merely being falsy — a team-mode player can have no
    team yet for other reasons (not joined one, team deleted), and falling
    back to their own user id in that case would let a teamless team-mode
    player's numeric user id collide with and act as a *real* team's id
    (team and user ids are both small sequential integers from the same
    namespace), an IDOR risk independent of user-mode support."""
    if _is_user_mode():
        user = get_current_user()
        return user.id if user else None
    team = get_current_team()
    return team.id if team else None


def _sqlite_to_ms(s):
    """Convert 'YYYY-MM-DD HH:MM:SS' (UTC) to Unix milliseconds."""
    try:
        dt = datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except Exception:
        return 0


def _to_connection(inst):
    """Convert monitor instance row dict to a connection object for view.js."""
    conn = {
        "type": inst.get("connection_type", "nc"),
        "host": inst.get("host", ""),
        "port": inst.get("port", 0),
    }
    # Wire extra_ports through so view.js can render all port mappings for
    # multi-port challenges (internal_ports: [80, 443] etc.).
    if inst.get("extra_ports"):
        conn["ports"] = inst["extra_ports"]
    return conn


# ── Challenge type ─────────────────────────────────────────────────────────────

class InstanceChallengeType(BaseChallenge):
    id = "instance"
    name = "instance"
    templates = {
        "create": "/plugins/nervctf_instance/assets/create.html",
        "update": "/plugins/nervctf_instance/assets/update.html",
        "view": "/plugins/nervctf_instance/assets/view.html",
    }
    scripts = {
        "create": "/plugins/nervctf_instance/assets/create.js",
        "update": "/plugins/nervctf_instance/assets/update.js",
        "view": "/plugins/nervctf_instance/assets/view.js",
    }

    @classmethod
    def create(cls, request):
        from .models.challenge import InstanceChallenge

        data = request.form or request.get_json() or {}

        try:
            internal_port = int(data.get("internal_port") or 1337)
            timeout_minutes = int(data.get("timeout_minutes") or 45)
            max_renewals = int(data.get("max_renewals") or 3)
        except (ValueError, TypeError) as e:
            return {"error": f"Invalid numeric field: {e}"}, 400

        challenge = InstanceChallenge(
            name=data.get("name", ""),
            description=data.get("description", ""),
            category=data.get("category", ""),
            value=int(data.get("value") or 0),
            state=data.get("state", "hidden"),
            max_attempts=int(data.get("max_attempts") or 0),
            type="instance",
            backend=data.get("backend", "docker"),
            image=data.get("image", ""),
            command=data.get("command", ""),
            compose_file=data.get("compose_file", "docker-compose.yml"),
            compose_service=data.get("compose_service", ""),
            lxc_image=data.get("lxc_image", ""),
            vagrantfile=data.get("vagrantfile", ""),
            internal_port=internal_port,
            connection=data.get("connection", "nc"),
            timeout_minutes=timeout_minutes,
            max_renewals=max_renewals,
            flag_mode=data.get("flag_mode", "static"),
            flag_prefix=data.get("flag_prefix", ""),
            flag_suffix=data.get("flag_suffix", ""),
            random_flag_length=int(data.get("random_flag_length") or 16),
        )

        # Dynamic scoring fields
        if data.get("initial"):
            challenge.initial_value = int(data["initial"])
            challenge.minimum_value = int(data.get("minimum") or 0)
            challenge.decay_value = int(data.get("decay") or 0)
            challenge.decay_function = data.get("decay_function", "linear")
            challenge.value = challenge.initial_value

        db.session.add(challenge)
        db.session.commit()

        _register_with_monitor(challenge)
        return challenge

    @classmethod
    def read(cls, challenge):
        from .models.challenge import InstanceChallenge

        chall = InstanceChallenge.query.filter_by(id=challenge.id).first()
        m = _monitor()

        data = {
            "id": challenge.id,
            "name": challenge.name,
            "value": challenge.value,
            "description": challenge.description,
            "category": challenge.category,
            "state": challenge.state,
            "max_attempts": challenge.max_attempts,
            "type": challenge.type,
            "type_data": {
                "id": cls.id,
                "name": cls.name,
                "templates": cls.templates,
                "scripts": cls.scripts,
            },
        }

        if chall:
            data.update(
                {
                    "backend": chall.backend,
                    "connection": chall.connection,
                    "timeout_minutes": chall.timeout_minutes,
                    "max_renewals": chall.max_renewals,
                    "flag_mode": chall.flag_mode,
                    "monitor_url": m["url"] if m else None,
                }
            )

        return data

    @classmethod
    def update(cls, challenge, request):
        from .models.challenge import InstanceChallenge

        data = request.form or request.get_json() or {}

        challenge.name = data.get("name", challenge.name)
        challenge.description = data.get("description", challenge.description)
        challenge.category = data.get("category", challenge.category)
        challenge.state = data.get("state", challenge.state)
        challenge.max_attempts = int(data.get("max_attempts") or 0)

        if data.get("value"):
            challenge.value = int(data["value"])

        chall = InstanceChallenge.query.filter_by(id=challenge.id).first()
        if chall:
            try:
                internal_port = int(data.get("internal_port") or chall.internal_port)
                timeout_minutes = int(data.get("timeout_minutes") or chall.timeout_minutes)
                max_renewals = int(data.get("max_renewals") or chall.max_renewals)
            except (ValueError, TypeError) as e:
                return {"error": f"Invalid numeric field: {e}"}, 400

            chall.backend = data.get("backend", chall.backend)
            chall.image = data.get("image", chall.image)
            chall.command = data.get("command", chall.command)
            chall.compose_file = data.get("compose_file", chall.compose_file)
            chall.compose_service = data.get("compose_service", chall.compose_service)
            chall.lxc_image = data.get("lxc_image", chall.lxc_image)
            chall.vagrantfile = data.get("vagrantfile", chall.vagrantfile)
            chall.internal_port = internal_port
            chall.connection = data.get("connection", chall.connection)
            chall.timeout_minutes = timeout_minutes
            chall.max_renewals = max_renewals
            chall.flag_mode = data.get("flag_mode", chall.flag_mode)
            chall.flag_prefix = data.get("flag_prefix", chall.flag_prefix)
            chall.flag_suffix = data.get("flag_suffix", chall.flag_suffix)
            chall.random_flag_length = int(
                data.get("random_flag_length") or chall.random_flag_length
            )
            if data.get("initial"):
                chall.initial_value = int(data["initial"])
                chall.minimum_value = int(data.get("minimum") or 0)
                chall.decay_value = int(data.get("decay") or 0)
                chall.decay_function = data.get("decay_function", "linear")
                challenge.value = chall.initial_value

        db.session.commit()
        _register_with_monitor(chall or challenge)
        return challenge

    @classmethod
    def delete(cls, challenge):
        _stop_all_instances(challenge)

        Fails.query.filter_by(challenge_id=challenge.id).delete()
        Solves.query.filter_by(challenge_id=challenge.id).delete()
        Flags.query.filter_by(challenge_id=challenge.id).delete()
        Hints.query.filter_by(challenge_id=challenge.id).delete()
        Tags.query.filter_by(challenge_id=challenge.id).delete()
        ChallengeFiles.query.filter_by(challenge_id=challenge.id).delete()

        from .models.challenge import InstanceChallenge

        InstanceChallenge.query.filter_by(id=challenge.id).delete()
        Challenges.query.filter_by(id=challenge.id).delete()
        db.session.commit()

    # CTFd >= 3.4 returns ChallengeResponse with a .success attribute.
    # CTFd <= 3.3 returns a (bool, str) tuple. We try .success first
    # because namedtuples are subscriptable — catching TypeError alone
    # does not distinguish between the two return types.
    @classmethod
    def attempt(cls, challenge, request):
        result = BaseChallenge.attempt(challenge, request)
        try:
            # ChallengeResponse object (CTFd >= 3.4): prefer named attribute over index
            # to be robust against namedtuple field-order changes.
            is_correct = bool(result.success)
        except AttributeError:
            # Legacy (bool, str) tuple (CTFd <= 3.3): no .success attribute.
            try:
                is_correct = bool(result[0])
            except (TypeError, IndexError):
                is_correct = False
        json_data = request.get_json(silent=True) or {}
        submitted = (json_data.get("submission") or request.form.get("submission") or "").strip()
        team_id = _team_id()
        from CTFd.utils.user import get_current_user
        user = get_current_user()
        user_id = user.id if user else None
        if team_id and user_id and submitted:
            m = _monitor()
            if m:
                try:
                    resp = req_lib.post(
                        f"{m['url']}/api/v1/plugin/attempt",
                        headers=_monitor_headers(m),
                        json={
                            "challenge_name": challenge.name,
                            "team_id": team_id,
                            "user_id": user_id,
                            "submitted_flag": submitted,
                            "is_correct": is_correct,
                        },
                        timeout=2,
                    )
                    if not resp.ok:
                        logger.warning("Monitor attempt POST failed: %s %s", resp.status_code, resp.text[:200])
                except Exception as e:
                    logger.warning("Monitor attempt POST error: %s", e)
        return result

    @classmethod
    def solve(cls, user, team, challenge, request):
        BaseChallenge.solve(user, team, challenge, request)
        # Tear down the instance now that the team has solved the challenge.
        # Same identity logic as `_team_id()` (gated on confirmed user-mode, not
        # mere team-absence — see its docstring) — this doesn't call that helper
        # since `team`/`user` are already given directly by CTFd's own solve()
        # signature, so there's no need to re-fetch them.
        team_id = (user.id if user else None) if _is_user_mode() else (team.id if team else None)
        if team_id:
            m = _monitor()
            if m:
                json_data = request.get_json(silent=True) or {}
                submitted = (json_data.get("submission") or request.form.get("submission") or "").strip()
                try:
                    req_lib.post(
                        f"{m['url']}/api/v1/plugin/solve",
                        headers=_monitor_headers(m),
                        json={
                            "challenge_name": challenge.name,
                            "team_id": team_id,
                            "user_id": user.id if user else None,
                            "submitted_flag": submitted,
                        },
                        timeout=10,
                    )
                except Exception as e:
                    logger.error("Monitor solve teardown error: %s", e)

    @classmethod
    def fail(cls, user, team, challenge, request):
        BaseChallenge.fail(user, team, challenge, request)


# ── Monitor helpers ───────────────────────────────────────────────────────────

def _register_with_monitor(challenge):
    m = _monitor()
    if not m:
        return

    config = {
        "backend": getattr(challenge, "backend", "docker"),
        "image": getattr(challenge, "image", None) or None,
        "command": getattr(challenge, "command", None) or None,
        "compose_file": getattr(challenge, "compose_file", None) or None,
        "compose_service": getattr(challenge, "compose_service", None) or None,
        "lxc_image": getattr(challenge, "lxc_image", None) or None,
        "vagrantfile": getattr(challenge, "vagrantfile", None) or None,
        "internal_port": getattr(challenge, "internal_port", 1337),
        "connection": getattr(challenge, "connection", "nc"),
        "timeout_minutes": getattr(challenge, "timeout_minutes", 45),
        "max_renewals": getattr(challenge, "max_renewals", 3),
        "flag_mode": getattr(challenge, "flag_mode", "static"),
        "flag_prefix": getattr(challenge, "flag_prefix", None) or None,
        "flag_suffix": getattr(challenge, "flag_suffix", None) or None,
        "random_flag_length": getattr(challenge, "random_flag_length", 16),
    }
    try:
        resp = req_lib.post(
            f"{m['url']}/api/v1/instance/register",
            headers=_monitor_headers(m),
            json={
                "challenge_name": challenge.name,
                "ctfd_id": challenge.id,
                "backend": config["backend"],
                "config_json": json.dumps(config),
            },
            timeout=5,
        )
        if not resp.ok:
            logger.error("Monitor register failed: %s", resp.text)
    except Exception as e:
        logger.error("Monitor register error: %s", e)


def _stop_all_instances(challenge):
    m = _monitor()
    if not m:
        return
    try:
        req_lib.delete(
            f"{m['url']}/api/v1/plugin/stop_all",
            headers=_monitor_headers(m),
            json={"challenge_name": challenge.name},
            timeout=5,
        )
    except Exception as e:
        logger.error("Failed to stop instance: %s", e)


# ── Blueprint — player-facing routes ─────────────────────────────────────────

bp = Blueprint("nervctf_instance", __name__)


@bp.route("/api/v1/containers/info/<int:challenge_id>", methods=["GET"])
@authed_only
def get_instance_info(challenge_id):
    from .models.challenge import InstanceChallenge

    challenge = InstanceChallenge.query.filter_by(id=challenge_id).first()
    if not challenge:
        return {"status": "not_found"}, 200

    if challenge.state != "visible":
        return {"error": "Challenge not available"}, 403

    team_id = _team_id()
    if not team_id:
        return {"error": "Not in a team"}, 403

    # If the team (or, in user-mode, the player themself) already solved this
    # challenge, no instance is needed. CTFd's own Solves rows are keyed by
    # team_id in team-mode but only by user_id in user-mode (team_id is NULL
    # there), so this can't just filter by `team_id = team_id` unconditionally.
    # Gated on confirmed user-mode (`_is_user_mode()`), not team-absence — same
    # reasoning as `_team_id()`.
    from CTFd.models import Solves
    if _is_user_mode():
        user = get_current_user()
        already_solved = Solves.query.filter_by(challenge_id=challenge.id, user_id=user.id).first() if user else None
    else:
        team = get_current_team()
        already_solved = Solves.query.filter_by(challenge_id=challenge.id, team_id=team.id).first() if team else None
    if already_solved:
        return {"status": "solved"}, 200

    m = _monitor()
    if not m:
        return {"status": "not_found", "error": "Monitor not configured"}, 200

    try:
        resp = req_lib.get(
            f"{m['url']}/api/v1/plugin/info",
            headers={"Authorization": f"Token {m['token']}"},
            params={"challenge_name": challenge.name, "team_id": team_id},
            timeout=10,
            allow_redirects=False,
        )
        if resp.status_code >= 500:
            logger.error("Monitor returned %s for info: %s", resp.status_code, resp.text[:500])
            return {"error": "Internal server error"}, 500
        data = _monitor_json(resp)
        status = data.get("status", "")
        if status == "running":
            resp_body = {
                "status": "running",
                "expires_at": _sqlite_to_ms(data.get("expires_at", "")),
                "connection": _to_connection(data),
            }
            if data.get("connections"):
                resp_body["connections"] = data["connections"]
            return resp_body, 200
        if status == "provisioning":
            return {
                "status": "provisioning",
                "expires_at": _sqlite_to_ms(data.get("expires_at", "")),
            }, 200
        return data, resp.status_code
    except Exception as e:
        logger.error("Route error: %s", e)
        return {"error": "Internal server error"}, 500


@bp.route("/api/v1/containers/request", methods=["POST"])
@authed_only
def request_instance():
    from .models.challenge import InstanceChallenge

    body = request.get_json() or {}
    challenge_id = body.get("challenge_id")
    challenge = InstanceChallenge.query.filter_by(id=challenge_id).first()
    if not challenge:
        return {"error": "Challenge not found"}, 404

    if challenge.state != "visible":
        return {"error": "Challenge not available"}, 403

    team_id = _team_id()
    if not team_id:
        return {"error": "Not in a team"}, 403

    m = _monitor()
    if not m:
        return {"error": "Monitor not configured"}, 503

    from CTFd.utils.user import get_current_user
    user = get_current_user()
    try:
        resp = req_lib.post(
            f"{m['url']}/api/v1/plugin/request",
            headers=_monitor_headers(m),
            json={
                "challenge_name": challenge.name,
                "team_id": team_id,
                "user_id": user.id if user else None,
            },
            timeout=15,
            allow_redirects=False,
        )
        if resp.status_code >= 500:
            logger.error("Monitor returned %s for request: %s", resp.status_code, resp.text[:500])
            return {"error": "Internal server error"}, 500
        data = _monitor_json(resp)
        if resp.ok and not data.get("error"):
            if data.get("status") == "provisioning":
                return {
                    "status": "provisioning",
                    "expires_at": _sqlite_to_ms(data.get("expires_at", "")),
                }, 200
            resp_body = {
                "expires_at": _sqlite_to_ms(data.get("expires_at", "")),
                "connection": _to_connection(data),
            }
            if data.get("connections"):
                resp_body["connections"] = data["connections"]
            return resp_body, 200
        return data, resp.status_code
    except Exception as e:
        logger.error("Route error: %s", e)
        return {"error": "Internal server error"}, 500


@bp.route("/api/v1/containers/renew", methods=["POST"])
@authed_only
def renew_instance():
    from .models.challenge import InstanceChallenge

    body = request.get_json() or {}
    challenge_id = body.get("challenge_id")
    challenge = InstanceChallenge.query.filter_by(id=challenge_id).first()
    if not challenge:
        return {"error": "Challenge not found"}, 404

    if challenge.state != "visible":
        return {"error": "Challenge not available"}, 403

    team_id = _team_id()
    if not team_id:
        return {"error": "Not in a team"}, 403

    m = _monitor()
    if not m:
        return {"error": "Monitor not configured"}, 503

    try:
        resp = req_lib.post(
            f"{m['url']}/api/v1/plugin/renew",
            headers=_monitor_headers(m),
            json={"challenge_name": challenge.name, "team_id": team_id},
            timeout=10,
            allow_redirects=False,
        )
        if resp.status_code >= 500:
            logger.error("Monitor returned %s for renew: %s", resp.status_code, resp.text[:500])
            return {"error": "Internal server error"}, 500
        data = _monitor_json(resp)
        if resp.ok and not data.get("error"):
            resp_body = {
                "expires_at": _sqlite_to_ms(data.get("expires_at", "")),
                "connection": _to_connection(data),
            }
            if data.get("connections"):
                resp_body["connections"] = data["connections"]
            return resp_body, 200
        return data, resp.status_code
    except Exception as e:
        logger.error("Route error: %s", e)
        return {"error": "Internal server error"}, 500


@bp.route("/api/v1/containers/stop", methods=["POST"])
@authed_only
def stop_instance():
    from .models.challenge import InstanceChallenge

    body = request.get_json() or {}
    challenge_id = body.get("challenge_id")
    challenge = InstanceChallenge.query.filter_by(id=challenge_id).first()
    if not challenge:
        return {"error": "Challenge not found"}, 404

    if challenge.state != "visible":
        return {"error": "Challenge not available"}, 403

    team_id = _team_id()
    if not team_id:
        return {"error": "Not in a team"}, 403

    m = _monitor()
    if not m:
        return {"error": "Monitor not configured"}, 503

    try:
        resp = req_lib.delete(
            f"{m['url']}/api/v1/plugin/stop",
            headers=_monitor_headers(m),
            json={"challenge_name": challenge.name, "team_id": team_id},
            timeout=30,
            allow_redirects=False,
        )
        if resp.status_code >= 500:
            logger.error("Monitor returned %s for stop: %s", resp.status_code, resp.text[:500])
            return {"error": "Internal server error"}, 500
        data = _monitor_json(resp)
        return data, resp.status_code
    except Exception as e:
        logger.error("Route error: %s", e)
        return {"error": "Internal server error"}, 500


# ── Plugin entry point ────────────────────────────────────────────────────────

def _default_index_content(event_name, event_description):
    """The landing page body CTFd's own /setup flow would have written.

    CTFd serves `/` from the Pages table (CTFd.views.static_html looks up the
    page whose route is "index"). Upstream creates that row inside the /setup
    view, so an instance set up programmatically — as NervCTF does below — has
    `setup = true` and no index page, and every request to `/` answers 404.
    """
    import html

    title = html.escape(event_name or "NervCTF")
    description = html.escape(event_description or "")
    description_block = (
        '\n        <p class="text-center">{}</p>'.format(description) if description else ""
    )
    return """<div class="row">
    <div class="col-md-6 offset-md-3">
        <h1 class="text-center" style="padding-top: 10vh;">{title}</h1>{description_block}
        <br>
        <h4 class="text-center">
            <a href="/challenges">Challenges</a> &middot;
            <a href="/scoreboard">Scoreboard</a>
        </h4>
        <h5 class="text-center">
            <a href="/admin">Log in as admin</a> to configure this CTF.
        </h5>
    </div>
</div>""".format(title=title, description_block=description_block)


def _ensure_index_page(event_name, event_description):
    """Create the `index` page once, if this instance has none.

    Called on every boot (not just first-run) so instances already set up by an
    older plugin stop answering 404 on `/`. A marker config key records that the
    page was created, so an admin who deletes it on purpose does not get it back
    on the next restart.
    """
    try:
        from CTFd.models import Configs, Pages, db
    except Exception as exc:  # depends on the CTFd build
        logger.warning("NervCTF index page unavailable: %s", exc)
        return

    marker = Configs.query.filter_by(key="nervctf_index_page_created").first()
    if marker is not None and str(marker.value).lower() == "true":
        return
    if Pages.query.filter_by(route="index").first() is None:
        page_fields = {
            "title": None,
            "route": "index",
            "content": _default_index_content(event_name, event_description),
            "draft": False,
            "hidden": False,
            "auth_required": False,
        }
        columns = {column.name for column in Pages.__table__.columns}
        db.session.add(
            Pages(**{k: v for k, v in page_fields.items() if k in columns})
        )
        logger.info("NervCTF created the CTFd index page")
    db.session.add(Configs(key="nervctf_index_page_created", value="true"))


def _maybe_complete_setup(app):
    """Create the first admin and write CTFd's base settings when the instance
    has not been set up yet.

    Driven by NERVCTF_EVENT_* / NERVCTF_ADMIN_* env vars written by the setup
    playbook. Runs only while CTFd's `setup` flag is absent or false, so it is a
    no-op on later boots.
    """
    admin_user = os.environ.get("NERVCTF_ADMIN_USER")
    admin_email = os.environ.get("NERVCTF_ADMIN_EMAIL")
    admin_password = os.environ.get("NERVCTF_ADMIN_PASSWORD")
    event_name = os.environ.get("NERVCTF_EVENT_NAME")
    if not (admin_user and admin_email and admin_password and event_name):
        return
    try:
        import bcrypt
        from CTFd.models import Configs, Users, db
    except Exception as exc:  # depends on the CTFd build
        logger.warning("NervCTF auto-setup unavailable: %s", exc)
        return

    try:
        with app.app_context():
            setup = Configs.query.filter_by(key="setup").first()
            if setup is not None and str(setup.value).lower() == "true":
                # Nothing left to set up, but an instance set up by an earlier
                # plugin version can still be missing its index page.
                _ensure_index_page(
                    event_name, os.environ.get("NERVCTF_EVENT_DESCRIPTION", "")
                )
                db.session.commit()
                return
            if Users.query.filter_by(name=admin_user).first() is None:
                # Detect how this build stores passwords. Some CTFd builds hash
                # on assignment through a Users.password setter; others expect a
                # pre-hashed value (this build uses passlib bcrypt_sha256).
                probe = Users(
                    name="__nervctf_probe__",
                    email="__nervctf_probe__@example.invalid",
                    password="__nervctf_probe__",
                )
                hashes_on_assignment = str(probe.password) != "__nervctf_probe__"
                if hashes_on_assignment:
                    password_value = admin_password
                else:
                    try:
                        from passlib.hash import bcrypt_sha256
                        password_value = bcrypt_sha256.hash(admin_password)
                    except Exception:
                        password_value = bcrypt.hashpw(
                            admin_password.encode("utf-8"),
                            bcrypt.gensalt(rounds=12),
                        ).decode("utf-8")
                admin_fields = {
                    "name": admin_user,
                    "email": admin_email,
                    "password": password_value,
                    "type": "admin",
                    "verified": True,
                    "hidden": True,
                    "banned": False,
                }
                # Filter to columns the installed CTFd actually maps; the
                # keyword-argument error on Configs shows this build is not
                # stock, so do not assume every optional column exists.
                columns = {column.name for column in Users.__table__.columns}
                db.session.add(
                    Users(**{k: v for k, v in admin_fields.items() if k in columns})
                )
            settings = {
                "ctf_name": event_name,
                "ctf_description": os.environ.get("NERVCTF_EVENT_DESCRIPTION", ""),
                "user_mode": os.environ.get("NERVCTF_USER_MODE", "teams"),
                "setup": "true",
            }
            for key, value in settings.items():
                row = Configs.query.filter_by(key=key).first()
                if row is None:
                    # Do not pass `type`: some CTFd builds' Configs model has no
                    # such attribute (the column may exist in the table, but the
                    # ORM does not expose it).
                    db.session.add(Configs(key=key, value=value))
                else:
                    row.value = value
            # CTFd's visibility decorators return None (causing Flask 500 TypeError)
            # when these keys are missing from `configs`. Seed CTFd's standard
            # defaults if absent so /challenges, /users, and /scoreboard work
            # immediately after auto-setup.
            for key, default_val in (
                ("challenge_visibility", "public"),
                ("account_visibility", "public"),
                ("score_visibility", "public"),
                ("registration_visibility", "public"),
            ):
                if Configs.query.filter_by(key=key).first() is None:
                    db.session.add(Configs(key=key, value=default_val))
            _ensure_index_page(
                event_name, os.environ.get("NERVCTF_EVENT_DESCRIPTION", "")
            )
            db.session.commit()
            try:
                from CTFd.cache import clear_config
                clear_config()
            except Exception:
                pass
            logger.info("NervCTF completed CTFd first-run setup (admin=%s)", admin_user)
    except Exception as exc:
        # During `flask db upgrade` the core tables may not exist yet; that is
        # expected and the next app boot retries once migrations have run.
        try:
            db.session.rollback()
        except Exception:
            pass
        logger.warning("NervCTF auto-setup failed: %s", exc)


def load(app):
    from CTFd.models import db as _db
    from .models.challenge import InstanceChallenge  # noqa: F401 — registers model

    with app.app_context():
        _db.create_all()

    _maybe_complete_setup(app)

    CHALLENGE_CLASSES["instance"] = InstanceChallengeType
    register_plugin_assets_directory(
        app, base_path="/plugins/nervctf_instance/assets/"
    )
    app.register_blueprint(bp)
    logger.info("NervCTF instance challenge plugin loaded.")
