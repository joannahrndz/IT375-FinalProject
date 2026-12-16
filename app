"""
IT375 Final Project - Track B: INTENTIONALLY INSECURE BASELINE
SecureNotes: a tiny notes app with users and an admin.
"""
import hashlib
from werkzeug.security import generate_password_hash
from werkzeug.security import check_password_hash
import sqlite3
import secrets 
import logging
from flask import Flask, request, session, redirect, render_template_string, g

app = Flask(__name__)

#logging added 
logging.basicConfig(
    filename="securityLogging.log",
    level=logging.INFO,
    format="%(filename)s- %(asctime)s _ %(levelname)s- %(message)s _ %(created)f")


app.secret_key = secrets.token_hex(32)  
DB = "securenotes.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT,
                            role TEXT, ssn TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        """
    )
   
    db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
               ("admin", generate_password_hash("Thebluelog1!"), "admin", generate_password_hash("000-00-0001")) )  # --- encoded password
    db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
               ("alice", generate_password_hash("password1"), "user", generate_password_hash("000-00-0002")))
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (2, 'Welcome', 'My first note')")
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (1, 'Admin only', 'Backup code: 7731')") 
    db.commit()
    db.close()


PAGE = """
<!doctype html><title>SecureNotes!!! :D </title>
<h1>SecureNotes! :D The most Secure</h1>
<p>{% if session.get('user') %}Logged in as {{ session['user'] }} |
<a href="/notes">My notes</a> | <a href="/search">Search</a> |
<a href="/admin">Admin</a> | <a href="/logout">Logout</a>
{% else %}<a href="/login">Login</a> | <a href="/register">Register</a>{% endif %}</p><hr>
{{ body|safe }}
"""


def page(body):
    return render_template_string(PAGE, body=body)


@app.route("/")
def index():
    return page("<p>Welcome to SecureNotes. We are storing your notes safely.</p>")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form["username"] 
        p = request.form["password"]
        sn = request.form["socialSecurityNum"]

        if len(u) < 4 or len(u) >27:
            return page ("Username can only be between 3 and 27 characters long")

        if len(p) < 8:
            return page("Password must be 8 characters long")

        role = request.form.get( "user") 
        h = generate_password_hash(p)
        hSN = generate_password_hash(sn)
        db = get_db()
        db.execute ("INSERT INTO users (username, password, role, ssn) VALUES ( ?, ?, ?, ?)", 
                   (u, h, "user", hSN)) 
        db.commit()
        return redirect("/login")
    return page(
            '<form method="post">'
            'User <input name="username">'
            'Password <input type="password" name="password">'
            'SSN <input name="socialSecurityNum">'
            '<button>Register</button>'
        '</form>')



@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method =="POST":
        u = request.form["username"]
        p = request.form["password"]
        
        db = get_db()
 
        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (u,)).fetchone()
 
        if user and check_password_hash(
            user["password"], p):
            
            logging.info("Sucessful login made")
            logging.info(f"{u} has logged in using their credentials")

            session["user"] = user["username"]
            session["uid"] = user["id"]
            
            session["role"] = user["role"]
 
            return redirect("/notes")


        logging.warning(f"Logging attempt has failed {u} attempted")
        return page("Login Error, attempt has failed")
 
    return page(
            '<form method="post">'
            'User <input name="username">'
            'Password <input type="password" name="password">'
            'SSN <input name="socialSecurityNum">'
            '<button>Login</button>'
        '</form>')


@app.route("/logout")
def logout():
    logging.info(f"user has logged out {session.get('user')}")
    session.clear()
    return redirect("/")


@app.route("/notes", methods=["GET", "POST"])
def notes():
    if "uid" not in session:
        return redirect("/login")
    db = get_db()


    if request.method == "POST":

        title = request.form["title"]
        body = request.form["body"]

        db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                   (session["uid"], title, body))
        db.commit()
        
    rows = db.execute("SELECT * FROM notes WHERE owner_id = ?", (session["uid"], )).fetchall()
    items = "".join(f"<li><a href='/note/{r['id']}'>{r['title']}</a></li>" for r in rows)
    form = ('<form method="post">Title <input name="title"> Body <input name="body">'
            '<button>Add note</button></form>')
    return page(f"<h2>My notes</h2><ul>{items}</ul>{form}")


@app.route("/note/<int:note_id>")
def note(note_id):
    if "uid" not in session:
        return redirect("/login")
    r = get_db().execute("SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, session["uid"])
                         ).fetchone()    #IDOR
    if not r: 
        logging.warning("Someone tried to view someone else's note")
        return "Acess Denied", 403



    return page(f"<h2>{r['title']}</h2><p>{r['body']}</p>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    results = ""
    if q:
        rows = get_db().execute(
            f"SELECT title FROM notes WHERE title LIKE ?", (f"%{q}%",)).fetchall()
        results = "".join(f"<li>{r['title']}</li>" for r in rows)
        results = f"<p>Results for {q}:</p><ul>{results}</ul>"
    return page('<form>Search <input name="q"><button>Go</button></form>' + results)


@app.route("/admin")
def admin():
    if "uid" not in session: 
        return redirect("/login")

    if session.get("role") != "admin":  
        logging.warning( f"Attempted admin access by {session.get('user')}")
        return "access denied you are not an admin", 403

   
    users = get_db().execute("SELECT * FROM users").fetchall()
    rows = "".join(
        f"<tr><td>{u['id']}</td>"
        f"<td>{u['username']}</td>"
        f"<td>{u['role']}</td></tr>"
        f"<td>{u['ssn'][-5:]}</td></tr>"
        for u in users)
          

    return page(
    f"<h2>Admin: all users</h2>"
    f"<table border=1>"
    f"<tr>"
    f"<th>ID</th>"
    f"<th>Username</th>"
    f"<th>Role</th>"
    f"<th>SSN</th>"
    f"</tr>"
    f"{rows}"
    f"</table>")
    

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False) 
