"""
منظف المتابَعين - Flask / Render
مع إلغاء متابعة جماعي آلي عبر instagrapi
"""

import hmac
import os
import random
import secrets
import threading
import time
import logging
import importlib.metadata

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

# حدود إلغاء المتابعة (قابلة للتعديل من متغيرات البيئة في Render)
UNFOLLOW_MAX_PER_RUN = int(os.environ.get("UNFOLLOW_MAX_PER_RUN") or 100)
UNFOLLOW_MIN_DELAY = float(os.environ.get("UNFOLLOW_MIN_DELAY") or 15)
UNFOLLOW_MAX_DELAY = float(os.environ.get("UNFOLLOW_MAX_DELAY") or 40)
# استراحة أطول بعد كل عدد معيّن من العمليات
UNFOLLOW_BATCH_SIZE = int(os.environ.get("UNFOLLOW_BATCH_SIZE") or 20)
UNFOLLOW_BATCH_PAUSE = float(os.environ.get("UNFOLLOW_BATCH_PAUSE") or 180)

STATES = {}
STATES_LOCK = threading.Lock()


# ---------------- معالجة الأخطاء ----------------

def explain_error(e):
    name = type(e).__name__
    msg = str(e).replace("\n", " ")
    low = (name + " " + msg).lower()

    hint = ""

    if "login_required" in low or "loginrequired" in low:
        hint = "الجلسة منتهية أو تحتاج إلى تسجيل دخول جديد"

    elif any(k in low for k in (
        "feedback_required", "spam", "action_blocked",
        "try again later", "429", "please wait"
    )):
        hint = "Instagram قيّد العملية مؤقتًا"

    elif "challenge" in low:
        hint = "Instagram طلب تحققًا أمنيًا"

    elif "twofactor" in low:
        hint = "الحساب يتطلب رمز التحقق الثنائي"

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

    logger.info("Instagram client initialized")

    try:
        version = importlib.metadata.version("instagrapi")
        logger.info("instagrapi version: %s", version)
    except Exception:
        logger.warning("Could not determine instagrapi version")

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

    if hmac.compare_digest(
        given.encode(),
        expected.encode()
    ):
        session["gate"] = True
        return jsonify(ok=True)

    return jsonify(
        error="كلمة الدخول غير صحيحة."
    ), 401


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
            error="هناك عملية قيد التشغيل."
        ), 409

    try:
        cl = new_client()

    except Exception as e:
        logger.exception(
            "Failed to initialize Instagram client"
        )

        return jsonify(
            error="تعذر تجهيز عميل Instagram: " + explain_error(e)
        ), 500

    try:
        if mode == "sid":

            sid_val = d.get("sid") or ""

            if not isinstance(sid_val, str):
                sid_val = ""

            sid_val = sid_val.strip()

            if not sid_val:
                return jsonify(
                    error="أدخل Session ID"
                ), 400

            cl.login_by_sessionid(sid_val)
            info = cl.account_info()

        else:

            user = d.get("username") or ""
            pw = d.get("password") or ""
            code = d.get("code") or ""

            if not isinstance(user, str):
                user = ""

            if not isinstance(pw, str):
                pw = ""

            if not isinstance(code, str):
                code = ""

            user = user.strip().lstrip("@")
            code = code.strip().replace(" ", "")

            if not user or not pw:
                return jsonify(
                    error="أدخل اسم المستخدم وكلمة المرور"
                ), 400

            if code:
                cl.login(
                    user,
                    pw,
                    verification_code=code
                )
            else:
                cl.login(user, pw)

            info = cl.account_info()

        if info is None or not getattr(info, "pk", None):
            raise RuntimeError(
                "Instagram returned incomplete account information"
            )

    except Exception as e:

        logger.exception("Instagram login failed")

        name = type(e).__name__

        if name == "TwoFactorRequired":
            msg = (
                "الحساب يتطلب التحقق بخطوتين. "
                "أدخل رمز التحقق."
            )

        elif name == "BadPassword":
            msg = "تعذر تسجيل الدخول. تحقق من بيانات الحساب."

        elif "Challenge" in name:
            msg = (
                "Instagram طلب تحققًا أمنيًا. "
                "أكمل التحقق من تطبيق Instagram."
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
        f"تم تسجيل الدخول: @{info.username}",
        "ok"
    )

    logger.info(
        "Instagram login successful: %s",
        info.username
    )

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
                error="هناك عملية قيد التشغيل."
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
            error="سجّل الدخول أولًا."
        ), 401

    if st.busy:
        return jsonify(
            error="هناك عملية قيد التشغيل."
        ), 409

    st.busy = "loading"
    st.log("جاري جلب قوائم الحساب...")

    def work():
        try:
            fing = st.cl.user_following(
                st.user_id,
                amount=0
            )

            st.log(
                f"تم جلب {len(fing)} حساب تتابعه",
                "ok"
            )

            fers = st.cl.user_followers(
                st.user_id,
                amount=0
            )

            st.log(
                f"تم جلب {len(fers)} متابع",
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
            logger.exception(
                "Failed to load Instagram lists"
            )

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


# ---------------- إلغاء المتابعة الجماعي ----------------

def _to_float(value, default):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


@app.route("/api/unfollow", methods=["POST"])
def unfollow():
    """
    JSON المتوقع:
      {
        "pks": ["123", "456"],       # اختياري: معرّفات محددة
        "only_non_followers": true,  # الافتراضي true: من لا يتابعونك فقط
        "limit": 50,                 # اختياري
        "min_delay": 15,             # اختياري (ثوانٍ)
        "max_delay": 40              # اختياري (ثوانٍ)
      }
    إذا لم تُرسل pks تُستخدم قائمة من لا يتابعونك.
    """
    if not gate_ok():
        return need_gate()

    st = get_state()

    if not st or not st.cl:
        return jsonify(error="سجّل الدخول أولًا."), 401

    if st.busy:
        return jsonify(error="هناك عملية قيد التشغيل."), 409

    if not st.following:
        return jsonify(
            error="اجلب القوائم أولًا قبل إلغاء المتابعة."
        ), 400

    d = request.get_json(silent=True) or {}

    only_non = d.get("only_non_followers", True) is not False

    # تحديد الأهداف
    raw_pks = d.get("pks")

    if isinstance(raw_pks, list) and raw_pks:
        targets = [
            str(pk) for pk in raw_pks
            if str(pk) in st.following
        ]
    else:
        targets = list(st.following.keys())

    if only_non:
        targets = [pk for pk in targets if pk not in st.followers]

    # إزالة التكرار مع الحفاظ على الترتيب
    targets = list(dict.fromkeys(targets))

    if not targets:
        return jsonify(error="لا توجد حسابات مطابقة للإلغاء."), 400

    # الحد الأقصى لكل تشغيلة
    limit = d.get("limit")

    try:
        limit = int(limit) if limit is not None else UNFOLLOW_MAX_PER_RUN
    except (TypeError, ValueError):
        limit = UNFOLLOW_MAX_PER_RUN

    limit = max(1, min(limit, UNFOLLOW_MAX_PER_RUN))
    targets = targets[:limit]

    # التأخير بين العمليات (لا ينزل عن الحد الأدنى المضبوط)
    min_d = max(
        _to_float(d.get("min_delay"), UNFOLLOW_MIN_DELAY),
        UNFOLLOW_MIN_DELAY
    )
    max_d = max(
        _to_float(d.get("max_delay"), UNFOLLOW_MAX_DELAY),
        min_d
    )

    st.stop_evt.clear()
    st.busy = "unfollowing"
    st.progress = [0, len(targets)]

    st.log(
        f"بدء إلغاء متابعة {len(targets)} حساب "
        f"(تأخير {min_d:.0f}-{max_d:.0f} ثانية بين كل عملية)",
        ""
    )

    def work():
        done = 0
        failed = 0

        try:
            for i, pk in enumerate(targets, start=1):

                if st.stop_evt.is_set():
                    st.log("تم إيقاف العملية بطلب المستخدم", "err")
                    break

                uname = st.following.get(pk, ["?", ""])[0]

                try:
                    ok = st.cl.user_unfollow(int(pk))

                    if ok:
                        done += 1
                        st.following.pop(pk, None)
                        st.log(f"تم إلغاء متابعة @{uname}", "ok")
                    else:
                        failed += 1
                        st.log(
                            f"لم يؤكد Instagram إلغاء متابعة @{uname}",
                            "err"
                        )

                except Exception as e:
                    failed += 1
                    logger.exception("Unfollow failed for %s", uname)
                    st.log(
                        f"فشل إلغاء متابعة @{uname}: {explain_error(e)}",
                        "err"
                    )

                    # عند أي تقييد/حظر نتوقف فورًا لحماية الحساب
                    if is_block_error(e):
                        st.log(
                            "تم إيقاف العملية تلقائيًا بسبب تقييد من "
                            "Instagram. انتظر عدة ساعات قبل المحاولة.",
                            "err"
                        )
                        break

                st.progress = [i, len(targets)]

                if i >= len(targets):
                    break

                # استراحة أطول بعد كل دفعة
                if UNFOLLOW_BATCH_SIZE and i % UNFOLLOW_BATCH_SIZE == 0:
                    pause = UNFOLLOW_BATCH_PAUSE * random.uniform(0.8, 1.2)
                    st.log(
                        f"استراحة {pause:.0f} ثانية بعد {i} عملية...",
                        ""
                    )
                    if st.stop_evt.wait(pause):
                        continue

                delay = random.uniform(min_d, max_d)

                # wait تنتهي فورًا إذا ضُغط إيقاف
                st.stop_evt.wait(delay)

            st.log(
                f"انتهت العملية: نجح {done} / فشل {failed}",
                "ok"
            )

        except Exception as e:
            logger.exception("Unfollow worker crashed")
            st.log(f"خطأ غير متوقع: {explain_error(e)}", "err")

        finally:
            st.busy = None

    threading.Thread(target=work, daemon=True).start()

    return jsonify(ok=True, total=len(targets))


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
            error="سجّل الدخول أولًا."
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