"""몽글페이지의 Flask 서버. 계정, 페이지, 메모를 SQLite에 보관합니다."""
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
import unicodedata

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent
# 실행 중 만들어지는 데이터는 공개 저장소 폴더 밖에 둡니다.
DATA = Path(os.environ.get("MONGLE_DATA", str(Path.home() / ".monglepage"))).expanduser()
DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
DATABASE = DATA / "class.sqlite3"
PAGES = os.environ.get("PAGES_URL", "").strip().rstrip("/") + "/"
if PAGES == "/":
    PAGES = ""
CLASS_CODE = os.environ.get("CLASS_CODE", "").strip()
SERVER = os.environ.get("MONGLE_SERVER","").strip().rstrip("/")
if SERVER and not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?|http://(127[.]0[.]0[.]1|localhost)(:[0-9]+)?",SERVER):
    raise ValueError("MONGLE_SERVER에는 서버의 HTTPS 주소만 입력하세요.")
if PAGES:
    parsed = urlsplit(PAGES)
    if (parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1")) or not parsed.hostname or parsed.query or parsed.fragment or parsed.username:
        raise ValueError("PAGES_URL에는 GitHub Pages의 HTTPS 주소를 입력하세요.")
    ORIGIN = f"{parsed.scheme}://{parsed.netloc}"
else:
    ORIGIN = ""

# 계정과 페이지는 일대다 관계이며, 메모는 해당 페이지에 연결됩니다.
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    nickname TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pages (
    id TEXT PRIMARY KEY,
    owner INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    public INTEGER NOT NULL,
    allow_notes INTEGER NOT NULL,
    changed INTEGER NOT NULL,
    content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memos (
    id TEXT PRIMARY KEY,
    page TEXT NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    color TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('wait','open','hidden')),
    x REAL NOT NULL, y REAL NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tickets (
    digest TEXT PRIMARY KEY, person INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    digest TEXT PRIMARY KEY, person INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS limits (bucket TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS owner_index ON pages(owner,changed);
CREATE INDEX IF NOT EXISTS page_index ON memos(page,created);
CREATE INDEX IF NOT EXISTS gallery_index ON pages(public,changed);
"""
with sqlite3.connect(DATABASE, timeout=15) as initial:
    initial.executescript(SCHEMA)
initial.close()

# Flask 쿠키 서명용 키도 서버에서만 사용합니다.
key_path = DATA / "session.key"
if not key_path.exists():
    try:
        with key_path.open("xb") as f:
            f.write(secrets.token_bytes(32))
    except FileExistsError:
        pass

app = Flask(__name__, static_folder=None, template_folder=str(ROOT))
app.config.update(SECRET_KEY=key_path.read_bytes(), MAX_CONTENT_LENGTH=14*1024*1024,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=PAGES.startswith("https://"),
                  SESSION_COOKIE_NAME="mongle_login")


def database():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE, timeout=15, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_database(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def transaction():
    # 저장 도중 오류가 나면 한 번의 작업 전체를 취소합니다.
    db = database()
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise


def now():
    return int(time.time())


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def front():
    return PAGES or request.host_url


def allowed_origin():
    return ORIGIN or request.host_url.rstrip("/")


def fail(message, status=400):
    abort(status, description=message)


@app.errorhandler(HTTPException)
def show_error(error):
    messages = {400:"잘못된 입력입니다.", 401:"다시 로그인해 주세요.", 403:"이 요청은 허용되지 않아요.",
                404:"비공개이거나 삭제된 페이지예요.", 409:"다른 창에서 수정했어요. 새로고침 후 다시 시도해 주세요.",
                413:"저장 용량을 초과했어요. 사진 크기나 개수를 줄여 주세요.", 429:"요청이 많아요. 잠시 후 다시 시도해 주세요."}
    custom = str(error.description)
    msg = custom if re.search("[가-힣]",custom) else messages.get(error.code,"요청을 처리하지 못했어요.")
    if request.path.startswith("/api/"):
        return jsonify(error=msg), error.code
    return msg, error.code, {"Content-Type":"text/plain; charset=utf-8"}


@app.errorhandler(sqlite3.OperationalError)
def database_busy(_):
    return jsonify(error="데이터베이스에 저장할 수 없어요. 잠시 후 다시 시도해 주세요."), 503


@app.before_request
def check_source():
    # Pages는 별도 주소에서 실행됩니다. 지정한 주소의 브라우저 요청만 허용합니다.
    origin = request.headers.get("Origin")
    if request.path.startswith("/api/"):
        if origin and origin != allowed_origin():
            abort(403)
        if request.method == "OPTIONS":
            return "", 204
        if request.method == "POST" and not request.is_json:
            abort(400)
    elif request.path == "/account" and request.method == "POST":
        if origin and origin != (SERVER or request.host_url.rstrip("/")):
            abort(403)


@app.after_request
def headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    if request.path == "/account":
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' " + allowed_origin() + "; frame-ancestors 'none'; base-uri 'none'"
    if request.path.startswith("/api/"):
        response.headers["Vary"] = "Origin"
        if request.headers.get("Origin") == allowed_origin():
            response.headers["Access-Control-Allow-Origin"] = allowed_origin()
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Access-Control-Max-Age"] = "600"
    return response


def rate_limit(label, maximum, seconds=60):
    # 한 교실은 같은 공인 IP를 쓸 수 있으므로 계정별 제한과 넉넉한 공통 제한을 분리합니다.
    key = digest(label) + ":" + str(now() // seconds)
    with transaction() as db:
        db.execute("DELETE FROM limits WHERE expires < ?", (now(),))
        db.execute("INSERT INTO limits VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+1",
                   (key,now()+seconds))
        if db.execute("SELECT hits FROM limits WHERE bucket=?", (key,)).fetchone()[0] > maximum:
            abort(429)


def payload():
    obj = request.get_json()
    if not isinstance(obj,dict):
        abort(400)
    return obj


def token_hash():
    scheme, _, token = request.headers.get("Authorization","").partition(" ")
    if scheme != "Bearer" or len(token) != 64:
        abort(401)
    return digest(token)


def user():
    row = database().execute("""SELECT users.* FROM tokens JOIN users ON users.id=tokens.person
                              WHERE tokens.digest=? AND tokens.expires>?""",(token_hash(),now())).fetchone()
    if row is None:
        abort(401)
    return row


@app.get("/")
def home():
    if PAGES:
        return redirect(PAGES)
    return (ROOT / "index.html").read_text(encoding="utf-8")


@app.get("/github/index.html")
def github_index():
    # 사용자가 HTML에 서버 주소를 직접 옮겨 적을 필요가 없도록 공개 주소만 넣습니다.
    if not PAGES:
        fail("먼저 서버의 PAGES_URL을 설정해 주세요.")
    base = SERVER or request.host_url.rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?|http://(127[.]0[.]0[.]1|localhost)(:[0-9]+)?",base):
        fail("서버의 HTTPS 주소에서 다운로드해 주세요.")
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    html = re.sub(r'const FLASK_SERVER = "[^"]*";', 'const FLASK_SERVER = '+json.dumps(base)+';', html, count=1)
    return html, 200, {"Content-Disposition":'attachment; filename="index.html"', "Content-Type":"text/html; charset=utf-8"}


@app.get("/api/health")
def health():
    database().execute("SELECT 1 FROM users LIMIT 1")
    return jsonify(ok=True, pages=front(), classCode=bool(CLASS_CODE))


# 로그인 화면은 Flask에서 직접 제공합니다. 비밀번호를 GitHub Pages에 입력하거나 보관하지 않습니다.
@app.route("/account",methods=["GET","POST"])
def account():
    mode = request.args.get("mode","login")
    challenge = request.args.get("challenge","")
    if mode not in ("login","register") or not re.fullmatch("[0-9a-f]{64}",challenge):
        return redirect(front())
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    name = unicodedata.normalize("NFKC",request.form.get("name","").strip())
    def form(message="",status=200):
        return render_template("account.html", register=mode=="register", challenge=challenge, name=name,
                               error=message, back=front(), code_needed=bool(CLASS_CODE), csrf=session["csrf"]), status
    if request.method == "GET":
        return form()
    if not secrets.compare_digest(session["csrf"].encode(),request.form.get("csrf","").encode()):
        return form("로그인 창을 새로 열고 다시 시도해 주세요.",403)
    if not re.fullmatch(r"[가-힣A-Za-z0-9_-]{2,16}",name):
        return form("별명은 한글, 영문, 숫자, - 또는 _로 2~16자까지 입력해 주세요.",400)
    handle = name.casefold()
    password = request.form.get("password","")
    if len(password)<8 or len(password)>96:
        return form("발표용 비밀번호를 8~96자로 입력해 주세요.",400)
    rate_limit("auth:"+handle,12,300)
    rate_limit("class:"+str(request.remote_addr),180,60)
    if mode=="register":
        if CLASS_CODE and not secrets.compare_digest(CLASS_CODE.encode(),request.form.get("join","").strip().encode()):
            return form("수업 참여 코드를 확인해 주세요.",403)
        if password!=request.form.get("repeat"):
            return form("비밀번호가 일치하지 않아요.",400)
        hashed = generate_password_hash(password)
        try:
            with transaction() as db:
                result = db.execute("INSERT INTO users(handle,nickname,password_hash) VALUES (?,?,?)",(handle,name,hashed))
                person = result.lastrowid
        except sqlite3.IntegrityError:
            return form("이미 사용 중인 별명이에요. 다른 별명을 골라 주세요.",409)
    else:
        student = database().execute("SELECT * FROM users WHERE handle=?",(handle,)).fetchone()
        if student is None or not check_password_hash(student["password_hash"],password):
            return form("별명 또는 비밀번호가 맞지 않아요.",401)
        person = student["id"]
    # 로그인 요청을 시작한 탭만 교환할 수 있는 일회용 코드입니다.
    code=secrets.token_hex(32)
    with transaction() as db:
        db.execute("DELETE FROM tickets WHERE expires<=?", (now(),))
        db.execute("DELETE FROM tokens WHERE expires<=?", (now(),))
        db.execute("INSERT INTO tickets VALUES (?,?,?,?)",(digest(code),person,challenge,now()+120))
    session.clear()
    return redirect(front()+"#login="+code,303)


@app.post("/api/exchange")
def exchange():
    data=payload()
    code, verifier=data.get("code",""),data.get("verifier","")
    if not all(isinstance(v,str) and re.fullmatch("[a-f0-9]{64}",v) for v in (code,verifier)):
        abort(401)
    token=secrets.token_hex(32)
    with transaction() as db:
        row=db.execute("SELECT * FROM tickets WHERE digest=? AND expires>?",(digest(code),now())).fetchone()
        if not row or not secrets.compare_digest(row["challenge"],digest(verifier)):
            abort(401)
        db.execute("DELETE FROM tickets WHERE digest=?",(digest(code),))
        db.execute("INSERT INTO tokens VALUES (?,?,?)",(digest(token),row["person"],now()+8*3600))
    return jsonify(token=token)


@app.post("/api/logout")
def logout():
    database().execute("DELETE FROM tokens WHERE digest=?",(token_hash(),))
    return jsonify(ok=True)


# 입력 검사. 공유 페이지에 임의 HTML이나 실행 코드를 삽입하지 않습니다.
def is_id(value):
    return isinstance(value,str) and bool(re.fullmatch("[0-9a-f]{32}",value))


def short(value,limit):
    if not isinstance(value,str) or not value.strip() or len(value)>limit:
        fail("글자 수와 필수 항목을 확인해 주세요.")
    return value.strip()


def image_size(value):
    if not isinstance(value,str) or len(value)>3*1024*1024 or not re.fullmatch(r"data:image/(?:png|jpeg|webp|gif);base64,[a-zA-Z0-9+/]+=*",value):
        fail("PNG, JPG, GIF, WebP 이미지를 확인해 주세요.")
    encoded = value.split(",", 1)[1]
    if (len(encoded.rstrip("="))*6)//8 > 2*1024*1024:
        fail("이미지 한 장의 크기는 2MB 이하여야 해요.",413)
    return len(value)


def page_data(p):
    if not isinstance(p,dict) or not is_id(p.get("id")):
        abort(400)
    p["name"]=short(p.get("name"),45)
    items=p.get("items")
    if not isinstance(items,list) or len(items)>300:
        abort(400)
    if p.get("bg"):
        image_size(p["bg"])
    for item in items:
        if not isinstance(item,dict) or item.get("type") not in ("text","sticker","image","clock","date","link","count"):
            abort(400)
        if item["type"]=="image":
            image_size(item.get("value"))
        if item["type"]=="link":
            url=urlsplit(short(item.get("url"),2048))
            if url.scheme not in ("https","http") or not url.hostname:
                fail("링크 주소를 확인해 주세요.")
    p["public"]=p.get("public") is True
    p["allow"]=p.get("allow") is not False
    p["updated"]=int(time.time()*1000)
    body=json.dumps(p,ensure_ascii=False,allow_nan=False,separators=(",",":"))
    if len(body.encode())>6*1024*1024:
        abort(413)
    return body


def coord(value,limit):
    if not isinstance(value,(int,float)) or not 0<=value<=limit:
        abort(400)
    return float(value)


def note_data(m):
    if not isinstance(m,dict) or not is_id(m.get("id")) or not is_id(m.get("page")):
        abort(400)
    if m.get("status") not in ("wait","open","hidden"):
        abort(400)
    if m.get("color") not in ("#fff1a9","#ffd2e3","#ded4ff","#cbf3d8","#cbe9ff"):
        m["color"]="#fff1a9"
    return (m["id"],m["page"],short(m.get("author"),20),short(m.get("text"),120),m["color"],m["status"],
            coord(m.get("x",8),76),coord(m.get("y",10),65),int(time.time()*1000))


def note_dict(row):
    data=dict(row)
    data["text"]=data.pop("body")
    return data


@app.get("/api/state")
def state():
    db=database()
    db.execute("BEGIN")
    person=user()
    mine=db.execute("SELECT content FROM pages WHERE owner=? ORDER BY changed DESC",(person["id"],))
    pages=[json.loads(row[0]) for row in mine]
    notes=db.execute("SELECT m.* FROM memos m JOIN pages p ON p.id=m.page WHERE p.owner=? ORDER BY created DESC",(person["id"],))
    return jsonify(nickname=person["nickname"], version=person["version"], pages=pages, memos=[note_dict(m) for m in notes])


def own_page(db,identifier,person):
    row=db.execute("SELECT owner FROM pages WHERE id=?",(identifier,)).fetchone()
    if row and row["owner"]!=person:
        abort(403)
    return row is not None


@app.post("/api/state")
def save_state():
    owner=user()["id"]
    data=payload()
    # 바뀐 항목만 갱신합니다. 다른 사람이 방금 남긴 메모를 덮어쓰지 않습니다.
    for key in ("pages","removedPages","memos","removedMemos"):
        if not isinstance(data.get(key),list) or len(data[key])>2000:
            abort(400)
    if not all(is_id(i) for i in data["removedPages"]+data["removedMemos"]):
        abort(400)
    try:
        updates=[(p,page_data(p)) for p in data["pages"]]
        notes=[note_data(m) for m in data["memos"]]
    except (ValueError,TypeError,OverflowError):
        abort(400)
    with transaction() as db:
        version=db.execute("SELECT version FROM users WHERE id=?",(owner,)).fetchone()[0]
        if version!=data.get("version"):
            abort(409)
        for identifier in data["removedPages"]:
            if own_page(db,identifier,owner):
                db.execute("DELETE FROM pages WHERE id=? AND owner=?",(identifier,owner))
        for p,body in updates:
            own_page(db,p["id"],owner)
            db.execute("""INSERT INTO pages VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                       title=excluded.title, public=excluded.public, allow_notes=excluded.allow_notes,
                       changed=excluded.changed, content=excluded.content WHERE pages.owner=excluded.owner""",
                       (p["id"],owner,p["name"],int(p["public"]),int(p["allow"]),p["updated"],body))
        count,size=db.execute("SELECT COUNT(*),COALESCE(SUM(length(CAST(content AS BLOB))),0) FROM pages WHERE owner=?",(owner,)).fetchone()
        if count>30 or size>12*1024*1024:
            fail("한 계정에 최대 30페이지, 총 12MB까지 저장할 수 있어요.",413)
        for identifier in data["removedMemos"]:
            db.execute("DELETE FROM memos WHERE id=? AND page IN (SELECT id FROM pages WHERE owner=?)",(identifier,owner))
        for values in notes:
            if not own_page(db,values[1],owner):
                abort(404)
            previous=db.execute("SELECT page FROM memos WHERE id=?",(values[0],)).fetchone()
            if previous and previous[0]!=values[1]:
                abort(403)
            db.execute("""INSERT INTO memos VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                       status=excluded.status, x=excluded.x, y=excluded.y WHERE memos.page=excluded.page""",values)
        db.execute("UPDATE users SET version=version+1 WHERE id=?",(owner,))
    return jsonify(version=version+1)


@app.get("/api/gallery")
def gallery():
    user()
    rows=database().execute("""SELECT p.id,p.title,p.changed,u.nickname FROM pages p
                            JOIN users u ON p.owner=u.id WHERE p.public=1 ORDER BY p.changed DESC LIMIT 120""")
    return jsonify(pages=[dict(row) for row in rows])


@app.route("/api/visit/<identifier>",methods=["GET","POST"])
def visit(identifier):
    if not is_id(identifier):
        abort(404)
    db=database()
    if request.method=="GET":
        db.execute("BEGIN")
        page=db.execute("SELECT content FROM pages WHERE id=? AND public=1",(identifier,)).fetchone()
        if not page:
            abort(404)
        notes=db.execute("SELECT * FROM memos WHERE page=? AND status='open' ORDER BY created",(identifier,))
        return jsonify(page=json.loads(page[0]),memos=[note_dict(m) for m in notes])
    data=payload()
    rate_limit("notes:"+str(request.remote_addr),180)
    with transaction() as db:
        page=db.execute("SELECT allow_notes FROM pages WHERE id=? AND public=1",(identifier,)).fetchone()
        if not page:
            abort(404)
        if not page[0]:
            fail("이 페이지는 메모를 받지 않아요.",403)
        if db.execute("SELECT count(*) FROM memos WHERE page=? AND status='wait'",(identifier,)).fetchone()[0]>=300:
            fail("승인 대기 중인 메모가 많아요. 나중에 다시 시도해 주세요.",429)
        data.update(page=identifier,id=secrets.token_hex(16),status="wait",x=5+secrets.randbelow(67),y=5+secrets.randbelow(48))
        db.execute("INSERT INTO memos VALUES(?,?,?,?,?,?,?,?,?)", note_data(data))
    return jsonify(ok=True),201


if __name__=="__main__":
    from waitress import serve
    print("몽글페이지를 실행했습니다. http://127.0.0.1:5000/ 에서 접속하세요.",flush=True)
    if os.environ.get("OPEN_BROWSER") == "1":
        import webbrowser
        from threading import Timer
        Timer(1, lambda: webbrowser.open("http://127.0.0.1:5000/")).start()
    serve(app,host="127.0.0.1",port=5000,threads=6)
