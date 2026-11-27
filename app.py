
"""
منظف المتابَعين - Flask / Render
إعدادات الدولة وإصلاح country_code=None
"""

import hmac
import os
import random
import secrets
import threading
import time
import logging
import traceback

from flask import Flask, jsonify, render_template, request, session

# ---------------- إعداد السجلات ----------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

logger = logging.getLogger(__name__)

# ---------------- إعداد Flask ----------------

app = Flask(__name__)

app.config["SECRET_KEY"] = (
    os.environ.get("SECRET_KEY") or secrets.token_hex(32)
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RENDER"))
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

SESSION_TTL = 60 * 60

STATES = {}
STATES_LOCK = threading.Lock()


# ---------------- أخطاء Instagram ----------------

def explain_error(e):
    name = type(e).__name__
    msg = str(e).replace("\n", " ")
    low = (name + " " + msg).lower()

    hint = ""

    if "login_required" in low or "loginrequired" in low:
        hint = "الجلسة منتهية: سجّل الدخول من جديد"

    elif any(k in low for k in (
        "feedback_required", "spam", "action_blocked",
        "try again later", "429", "please wait"
    )):
        hint = "Instagram قيّد العملية مؤقتاً"

    elif "challenge" in low:
        hint = "Instagram طلب تحققاً أمنياً"

    return f"{name}: {msg[:250]}" + (
        f" — {hint}" if hint else ""
    )


def is_block_error(e):
    low = (type(e).__name__ + " " + str(e)).lower()

    return any(k in low for k in (
        "feedback_required",
        "spam",
        "action_blocked",
        "try again later",
        "429",
        "please wait",
        "challenge",
        "login_required"
    ))


# ---------------- حالة المستخدم ----------------

class State:
    def __init__(self):
        self.cl = None
        self.user_id = None
        self.username = ""
        self.following = {}
        self.followers = set()
        self.logs = []
        self.busy = None
        self.progress = [0, 0]
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.touched = time.time()

    def log(self, msg, kind=""):
        with self.lock:
            self.logs.append({
                "t": time.strftime("%H:%M:%S"),
                "msg": msg,
                "kind": kind
            })

            if len(self.logs) > 500:
                self.logs = self.logs[-500:]


def _cleanup():
    now = time.time()

    with STATES_LOCK:
        expired = [
            sid for sid, st in STATES.items()
            if now - st.touched > SESSION_TTL and not st.busy
        ]

        for sid in expired:
            STATES.pop(sid, None)


def get_state(create=False):
    sid = session.get("sid")

    with STATES_LOCK:
        st = STATES.get(sid) if sid else None

        if st is None and create:
            sid = secrets.token_hex(16)
            session["sid"] = sid
            st = STATES[sid] = State()

    if st:
        st.touched = time.time()

    return st


def gate_ok():
    return bool(session.get("gate"))


def need_gate():
    return jsonify(
        error="غير مصرّح. أدخل كلمة دخول الموقع."
    ), 401


# ---------------- إنشاء عميل Instagram ----------------

def new_client():
    from instagrapi import Client

    cl = Client()

    # إعداد الدولة: الأردن
    cl.set_country("JO")
    cl.set_country_code(962)

    # إعدادات اللغة
    cl.set_locale("en_US")

    # فاصل الطلبات
    cl.delay_range = [1, 3]

    # التحقق من الإعدادات في السجلات
    settings = cl.get_settings()

    logger.info(
        "Instagram client initialized. Country=%s, CountryCode=%s",
        settings.get("country"),
        settings.get("country_code")
    )

    return cl


# ---------------- الصفحات ----------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/healthz")
def healthz():
    return "ok", 200


# ---------------- بوابة الموقع ----------------

@app.route("/api/gate", methods=["POST"])
def gate():
    expected = os.environ.get("APP_PASSWORD", "")

    if not expected:
        return jsonify(
            error="لم يتم ضبط APP_PASSWORD في إعدادات Render."
        ), 500

    data = request.get_json(silent=True) or {}
    given = data.get("password", "")

    if not isinstance(given, str):
        given = ""

    time.sleep(0.6)

    if hmac.compare_digest(given.encode(), expected.encode()):
        session["gate"] = True
        return jsonify(ok=True)

    return jsonify(error="كلمة الدخول غير صحيحة."), 401


@app.route("/api/me")
def me():
    st = get_state()

    return jsonify(
        gate=gate_ok(),
        logged_in=bool(st and st.cl),
        username=st.username if st else ""
    )


# ---------------- تسجيل الدخول ----------------

@app.route("/api/login", methods=["POST"])
def login():
    if not gate_ok():
        return need_gate()

    _cleanup()

    d = request.get_json(silent=True) or {}

    mode = d.get("mode", "pw")

    st = get_state(create=True)

    if st.busy:
        return jsonify(
            error="في عملية شغّالة، أوقفها أولاً."
        ), 409

    try:
        cl = new_client()

    except Exception as e:
        logger.exception("Failed to initialize Instagram client")

        return jsonify(
            error="تعذر تجهيز عميل Instagram: " + explain_error(e)
        ), 500

    try:
        if mode == "sid":

            sid_val = (d.get("sid") or "").strip()

            if not sid_val:
                return jsonify(
                    error="أدخل Session ID"
                ), 400

            cl.login_by_sessionid(sid_val)

            info = cl.account_info()

            cl.get_timeline_feed()

        else:

            user = (
                d.get("username") or ""
            ).strip().lstrip("@")

            pw = d.get("password") or ""

            code = (
                d.get("code") or ""
            ).strip().replace(" ", "")

            if not isinstance(pw, str):
                pw = ""

            if not user or not pw:
                return jsonify(
                    error="أدخل اسم المستخدم وكلمة المرور"
                ), 400

            cl.login(
                user,
                pw,
                verification_code=code
            )

            info = cl.account_info()

    except Exception as e:

        # إظهار السطر الحقيقي في Render Logs
        logger.exception("Instagram login failed")

        name = type(e).__name__

        if name == "TwoFactorRequired":
            msg = (
                "الحساب عليه تحقق بخطوتين: "
                "أدخل رمز التحقق ثم أعد المحاولة"
            )

        elif name == "BadPassword":
            msg = "اسم المستخدم أو كلمة المرور غير صحيحة"

        elif "Challenge" in name:
            msg = (
                "Instagram طلب تحققاً أمنياً. "
                "افتح التطبيق وأكمل التحقق"
            )

        else:
            msg = explain_error(e)

        return jsonify(
            error="فشل تسجيل الدخول: " + msg
        ), 400

    st.cl = cl
    st.user_id = str(info.pk)
    st.username = info.username

    st.following = {}
    st.followers = set()

    st.log(
        f"تم تسجيل الدخول: @{info.username} ✔",
        "ok"
    )

    logger.info("Instagram login successful: %s", info.username)

    return jsonify(
        ok=True,
        username=info.username
    )


# ---------------- تسجيل الخروج ----------------

@app.route("/api/logout", methods=["POST"])
def logout():
    st = get_state()

    if st:
        if st.busy:
            return jsonify(
                error="في عملية شغّالة، أوقفها أولاً."
            ), 409

        sid = session.get("sid")

        with STATES_LOCK:
            STATES.pop(sid, None)

    session.pop("sid", None)

    return jsonify(ok=True)


# ---------------- جلب القوائم ----------------

@app.route("/api/load", methods=["POST"])
def load():
    if not gate_ok():
        return need_gate()

    st = get_state()

    if not st or not st.cl:
        return jsonify(
            error="سجّل الدخول أولاً."
        ), 401

    if st.busy:
        return jsonify(
            error="في عملية شغّالة."
        ), 409

    st.busy = "loading"

    st.log(
        "جاري جلب قائمة المتابَعين والمتابِعين..."
    )

    def work():
        try:
            fing = st.cl.user_following(
                st.user_id,
                amount=0
            )

            st.log(
                f"تم جلب {len(fing)} حساب تتابعه ✔",
                "ok"
            )

            fers = st.cl.user_followers(
                st.user_id,
                amount=0
            )

            st.log(
                f"تم جلب {len(fers)} متابع ✔",
                "ok"
            )

            st.following = {
                str(pk): [
                    u.username,
                    u.full_name or ""
                ]
                for pk, u in fing.items()
            }

            st.followers = {
                str(pk) for pk in fers
            }

        except Exception as e:
            logger.exception("Failed to load Instagram lists")

            st.log(
                f"فشل جلب القوائم: {explain_error(e)}",
                "err"
            )

        finally:
            st.busy = None

    threading.Thread(
        target=work,
        daemon=True
    ).start()

    return jsonify(ok=True)


# ---------------- إلغاء المتابعة ----------------

@app.route("/api/unfollow", methods=["POST"])
def unfollow():
    if not gate_ok():
        return need_gate()

    st = get_state()

    if not st or not st.cl:
        return jsonify(
            error="سجّل الدخول أولاً."
        ), 401

    if st.busy:
        return jsonify(
            error="في عملية شغّالة."
        ), 409

    d = request.get_json(silent=True) or {}

    wl = {
        str(x).lower()
        for x in (d.get("whitelist") or [])
    }

    sel = [
        str(pk)
        for pk in (d.get("pks") or [])
        if str(pk) in st.following
    ]

    targets = [
        pk for pk in sel
        if st.following[pk][0].lower() not in wl
    ]

    skipped = len(sel) - len(targets)

    if not targets:
        return jsonify(
            error="حدد حسابات من القائمة أولاً."
        ), 400

    try:
        limit = max(
            1,
            min(5000, int(d.get("limit", 100)))
        )

        delay = max(
            5,
            min(600, int(d.get("delay", 30)))
        )

    except (TypeError, ValueError):
        return jsonify(
            error="قيم الخيارات غير صحيحة."
        ), 400

    targets = targets[:limit]

    st.busy = "unfollowing"
    st.stop_evt.clear()
    st.progress = [0, len(targets)]

    if skipped:
        st.log(f"تم تخطي {skipped} حساب محمي")

    def work():
        done = 0
        failed = 0

        try:
            for n, pk in enumerate(targets, 1):

                if st.stop_evt.is_set():
                    st.log("تم الإيقاف من المستخدم")
                    break

                uname = st.following.get(
                    pk, ["?", ""]
                )[0]

                try:
                    ok = st.cl.user_unfollow(int(pk))

                    if ok:
                        done += 1

                        st.log(
                            f"({n}/{len(targets)}) "
                            f"تم إلغاء متابعة @{uname}",
                            "ok"
                        )

                        st.following.pop(pk, None)

                    else:
                        failed += 1

                        st.log(
                            f"({n}/{len(targets)}) "
                            f"لم تنجح العملية مع @{uname}",
                            "err"
                        )

                except Exception as e:
                    failed += 1

                    logger.exception(
                        "Unfollow operation failed"
                    )

                    st.log(
                        f"فشل @{uname}: {explain_error(e)}",
                        "err"
                    )

                    if is_block_error(e):
                        st.log(
                            "تم إيقاف العملية بسبب تقييد من Instagram",
                            "err"
                        )
                        break

                st.progress = [n, len(targets)]

                if n < len(targets) and not st.stop_evt.is_set():
                    st.stop_evt.wait(
                        delay * random.uniform(0.8, 1.4)
                    )

            st.log(
                f"انتهى — نجح: {done} | فشل: {failed}",
                "ok"
            )

        finally:
            st.busy = None

    threading.Thread(
        target=work,
        daemon=True
    ).start()

    return jsonify(
        ok=True,
        total=len(targets),
        skipped=skipped
    )


# ---------------- إيقاف العملية ----------------

@app.route("/api/stop", methods=["POST"])
def stop():
    if not gate_ok():
        return need_gate()

    st = get_state()

    if st:
        st.stop_evt.set()

    return jsonify(ok=True)


# ---------------- حالة التطبيق ----------------

@app.route("/api/status")
def status():
    if not gate_ok():
        return need_gate()

    st = get_state()

    if not st or not st.cl:
        return jsonify(
            error="سجّل الدخول أولاً."
        ), 401

    after = request.args.get(
        "after",
        default=0,
        type=int
    )

    with st.lock:
        logs = st.logs[after:]
        total_logs = len(st.logs)

    return jsonify(
        busy=st.busy,
        progress=st.progress,
        username=st.username,

        following=[
            {
                "pk": pk,
                "username": v[0],
                "name": v[1],
                "back": pk in st.followers
            }
            for pk, v in st.following.items()
        ],

        followers_count=len(st.followers),
        logs=logs,
        log_next=total_logs
    )


# ---------------- تشغيل التطبيق ----------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT") or 10000)

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )
