"""
منظّف المتابَعين - نسخة ويب (Render)
نفس منطق الأداة المكتبية: جلب المتابَعين، تحديد من لا يتابعك، قائمة حماية،
فاصل عشوائي وحد أقصى، وإيقاف تلقائي عند أي تقييد من إنستغرام.

متغيرات البيئة:
  APP_PASSWORD  (إلزامي)  كلمة دخول للموقع نفسه حتى لا يستخدمه غيرك
  SECRET_KEY    (اختياري) مفتاح توقيع الكوكيز
"""
import hmac
import os
import random
import secrets
import threading
import time

from flask import Flask, jsonify, render_template, request, session

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RENDER"))
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

SESSION_TTL = 60 * 60  # ساعة بدون نشاط ثم تُحذف الجلسة من الذاكرة
STATES = {}  # sid -> State
STATES_LOCK = threading.Lock()


# ---------------- أخطاء إنستغرام (نفس منطق الأداة الأصلية) ----------------
def explain_error(e):
    name = type(e).__name__
    msg = str(e).replace("\n", " ")
    low = (name + " " + msg).lower()
    hint = ""
    if "login_required" in low or "loginrequired" in low:
        hint = "الجلسة منتهية: سجّل دخول من جديد"
    elif any(k in low for k in ("feedback_required", "spam", "action_blocked", "try again later", "429", "please wait")):
        hint = "انستغرام قيّد العملية مؤقتاً: توقف عدة ساعات (يفضّل 24 ساعة) وارفع الفاصل الزمني"
    elif "challenge" in low:
        hint = "انستغرام طلب تحقق أمني: افتح التطبيق ووافق أنه إنت ثم أعد المحاولة"
    return f"{name}: {msg[:250]}" + (f" — {hint}" if hint else "")


def is_block_error(e):
    low = (type(e).__name__ + " " + str(e)).lower()
    return any(k in low for k in ("feedback_required", "spam", "action_blocked", "try again later",
                                  "429", "please wait", "challenge", "login_required"))


# ---------------- حالة كل مستخدم ----------------
class State:
    def __init__(self):
        self.cl = None
        self.user_id = None
        self.username = ""
        self.following = {}      # pk -> [username, full_name]
        self.followers = set()   # pks
        self.logs = []           # [{"t","msg","kind"}]
        self.busy = None         # None | "loading" | "unfollowing"
        self.progress = [0, 0]   # [done, total]
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.touched = time.time()

    def log(self, msg, kind=""):
        with self.lock:
            self.logs.append({"t": time.strftime("%H:%M:%S"), "msg": msg, "kind": kind})
            if len(self.logs) > 500:
                self.logs = self.logs[-500:]


def _cleanup():
    now = time.time()
    with STATES_LOCK:
        for sid in [s for s, st in STATES.items() if now - st.touched > SESSION_TTL and not st.busy]:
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
    return jsonify(error="غير مصرّح. أدخل كلمة دخول الموقع."), 401


# ---------------- الصفحات ----------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/healthz")
def healthz():
    return "ok", 200


# ---------------- بوابة الدخول للموقع ----------------
@app.route("/api/gate", methods=["POST"])
def gate():
    expected = os.environ.get("APP_PASSWORD", "")
    if not expected:
        return jsonify(error="لم يتم ضبط APP_PASSWORD في إعدادات Render."), 500
    given = (request.get_json(silent=True) or {}).get("password", "")
    time.sleep(0.6)  # تبطيء تخمين كلمة الدخول
    if hmac.compare_digest(given.encode(), expected.encode()):
        session["gate"] = True
        return jsonify(ok=True)
    return jsonify(error="كلمة الدخول غير صحيحة."), 401


@app.route("/api/me")
def me():
    st = get_state()
    return jsonify(gate=gate_ok(), logged_in=bool(st and st.cl), username=st.username if st else "")


# ---------------- تسجيل الدخول لإنستغرام ----------------
@app.route("/api/login", methods=["POST"])
def login():
    if not gate_ok():
        return need_gate()
    _cleanup()
    d = request.get_json(silent=True) or {}
    mode = d.get("mode", "pw")
    st = get_state(create=True)
    if st.busy:
        return jsonify(error="في عملية شغّالة، أوقفها أولاً."), 409

    try:
        from instagrapi import Client
    except Exception as e:  # pragma: no cover
        return jsonify(error=f"مكتبة instagrapi غير مثبتة: {e}"), 500

    def new_client():
        c = Client()
        c.delay_range = [1, 3]
        return c

    try:
        if mode == "sid":
            sid_val = (d.get("sid") or "").strip()
            if not sid_val:
                return jsonify(error="أدخل الـ Session ID"), 400
            cl = new_client()
            cl.login_by_sessionid(sid_val)
            info = cl.account_info()
            cl.get_timeline_feed()
        else:
            user = (d.get("username") or "").strip().lstrip("@")
            pw = d.get("password") or ""
            code = (d.get("code") or "").strip().replace(" ", "")
            if not user or not pw:
                return jsonify(error="أدخل اسم المستخدم وكلمة المرور"), 400
            cl = new_client()
            cl.login(user, pw, verification_code=code)
            info = cl.account_info()
    except Exception as e:
        name = type(e).__name__
        if name == "TwoFactorRequired":
            msg = "الحساب عليه تحقق بخطوتين: اكتب الرمز في خانة 2FA وأعد المحاولة"
        elif name == "BadPassword":
            msg = "اسم المستخدم أو كلمة المرور غير صحيحة"
        elif "Challenge" in name:
            msg = "انستغرام طلب تحقق أمني. افتح التطبيق ووافق أنه إنت ثم أعد المحاولة"
        else:
            msg = explain_error(e)
        return jsonify(error="فشل تسجيل الدخول: " + msg), 400

    st.cl = cl
    st.user_id = str(info.pk)
    st.username = info.username
    st.following, st.followers = {}, set()
    st.log(f"تم تسجيل الدخول: @{info.username} ✔", "ok")
    return jsonify(ok=True, username=info.username)


@app.route("/api/logout", methods=["POST"])
def logout():
    st = get_state()
    if st:
        if st.busy:
            return jsonify(error="في عملية شغّالة، أوقفها أولاً."), 409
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
        return jsonify(error="سجّل الدخول أولاً."), 401
    if st.busy:
        return jsonify(error="في عملية شغّالة."), 409
    st.busy = "loading"
    st.log("جاري جلب قائمة المتابَعين والمتابِعين (قد تستغرق وقتاً لو الأعداد كبيرة)...")

    def work():
        try:
            fing = st.cl.user_following(st.user_id, amount=0)
            st.log(f"تم جلب {len(fing)} حساب تتابعه ✔", "ok")
            fers = st.cl.user_followers(st.user_id, amount=0)
            st.log(f"تم جلب {len(fers)} متابِع ✔", "ok")
            st.following = {str(pk): [u.username, u.full_name or ""] for pk, u in fing.items()}
            st.followers = {str(pk) for pk in fers}
        except Exception as e:
            st.log(f"فشل جلب القوائم: {explain_error(e)}", "err")
        finally:
            st.busy = None

    threading.Thread(target=work, daemon=True).start()
    return jsonify(ok=True)


# ---------------- إلغاء المتابعة ----------------
@app.route("/api/unfollow", methods=["POST"])
def unfollow():
    if not gate_ok():
        return need_gate()
    st = get_state()
    if not st or not st.cl:
        return jsonify(error="سجّل الدخول أولاً."), 401
    if st.busy:
        return jsonify(error="في عملية شغّالة."), 409

    d = request.get_json(silent=True) or {}
    wl = {str(x).lower() for x in (d.get("whitelist") or [])}
    sel = [str(pk) for pk in (d.get("pks") or []) if str(pk) in st.following]
    targets = [pk for pk in sel if st.following[pk][0].lower() not in wl]
    skipped = len(sel) - len(targets)
    if not targets:
        return jsonify(error="حدد حسابات (غير محمية) من القائمة أولاً."), 400

    try:
        limit = max(1, min(5000, int(d.get("limit", 100))))
        delay = max(5, min(600, int(d.get("delay", 30))))
    except (TypeError, ValueError):
        return jsonify(error="قيم الخيارات غير صحيحة."), 400
    targets = targets[:limit]

    st.busy = "unfollowing"
    st.stop_evt.clear()
    st.progress = [0, len(targets)]
    if skipped:
        st.log(f"تم تخطي {skipped} حساب محمي")

    def work():
        done = failed = 0
        try:
            for n, pk in enumerate(targets, 1):
                if st.stop_evt.is_set():
                    st.log("تم الإيقاف من المستخدم")
                    break
                uname = st.following.get(pk, ["?", ""])[0]
                try:
                    ok = st.cl.user_unfollow(int(pk))
                    if ok:
                        done += 1
                        st.log(f"({n}/{len(targets)}) ✔ ألغيت متابعة @{uname}", "ok")
                        st.following.pop(pk, None)
                    else:
                        failed += 1
                        st.log(f"({n}/{len(targets)}) ✘ فشل مع @{uname}", "err")
                except Exception as e:
                    failed += 1
                    st.log(f"({n}/{len(targets)}) ✘ فشل @{uname} — {explain_error(e)}", "err")
                    if is_block_error(e):
                        st.log("⛔ تم الإيقاف تلقائياً لحماية حسابك. جرّب لاحقاً بفاصل أطول.", "err")
                        break
                st.progress = [n, len(targets)]
                if n < len(targets) and not st.stop_evt.is_set():
                    st.stop_evt.wait(delay * random.uniform(0.8, 1.4))
            st.log(f"انتهى ✔ — نجح: {done} | فشل: {failed}", "ok")
        finally:
            st.busy = None

    threading.Thread(target=work, daemon=True).start()
    return jsonify(ok=True, total=len(targets), skipped=skipped)


@app.route("/api/stop", methods=["POST"])
def stop():
    if not gate_ok():
        return need_gate()
    st = get_state()
    if st:
        st.stop_evt.set()
    return jsonify(ok=True)


# ---------------- الحالة (يستعلم عنها المتصفح كل ثانيتين) ----------------
@app.route("/api/status")
def status():
    if not gate_ok():
        return need_gate()
    st = get_state()
    if not st or not st.cl:
        return jsonify(error="سجّل الدخول أولاً."), 401
    after = request.args.get("after", default=0, type=int)
    with st.lock:
        logs = st.logs[after:]
        total_logs = len(st.logs)
    return jsonify(
        busy=st.busy,
        progress=st.progress,
        username=st.username,
        following=[{"pk": pk, "username": v[0], "name": v[1], "back": pk in st.followers}
                   for pk, v in st.following.items()],
        followers_count=len(st.followers),
        logs=logs,
        log_next=total_logs,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
