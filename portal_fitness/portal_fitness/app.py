import os, json, threading, uuid
from datetime import datetime
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

load_dotenv()
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_FILE = DATA_DIR / "database.json"
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
db_lock = threading.Lock()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError("Configure SECRET_KEY no arquivo .env com pelo menos 32 caracteres.")
app.config.update(
    MAX_CONTENT_LENGTH=3 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").lower() == "true",
)

def ensure_database():
    DATA_DIR.mkdir(exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if not DB_FILE.exists():
        DB_FILE.write_text("[]", encoding="utf-8")
    try:
        data = json.loads(DB_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("Formato inválido")
    except (json.JSONDecodeError, ValueError):
        raise RuntimeError("database.json está inválido. Faça uma cópia antes de corrigi-lo.")

def read_users():
    ensure_database()
    with db_lock:
        return json.loads(DB_FILE.read_text(encoding="utf-8"))

def write_users(users):
    DATA_DIR.mkdir(exist_ok=True)
    with db_lock:
        temp = DB_FILE.with_suffix(".tmp")
        temp.write_text(json.dumps(users, ensure_ascii=False, indent=4), encoding="utf-8")
        temp.replace(DB_FILE)

def public_user(user):
    return {k: v for k, v in user.items() if k != "senha_hash"}

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    user = next((u for u in read_users() if u["id"] == uid and not u.get("excluido", False)), None)
    if not user:
        session.clear()
        return None
    # Revalida a função no banco para impedir permissões obsoletas na sessão.
    session["funcao"] = user.get("funcao", "comum")
    session["email"] = user["email"]
    return user

@app.context_processor
def inject_user():
    return {"usuario_logado": public_user(current_user()) if session.get("user_id") else None}

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            abort(401)
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            abort(401)
        if user.get("funcao") != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

def find_user(users, uid):
    return next((u for u in users if u["id"] == uid), None)

def valid_email(email):
    return "@" in email and "." in email.rsplit("@", 1)[-1] and len(email) <= 254

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def save_photo(file, user_id):
    if not file or not file.filename:
        return None
    if not allowed_file(file.filename):
        raise ValueError("Use uma imagem PNG, JPG, JPEG ou WEBP.")
    ext = secure_filename(file.filename).rsplit(".", 1)[1].lower()
    filename = f"usuario_{user_id}_{uuid.uuid4().hex[:8]}.{ext}"
    file.save(UPLOAD_DIR / filename)
    return f"static/uploads/{filename}"

def bootstrap_admin():
    email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("ADMIN_PASSWORD", "")
    if not email or not password:
        return
    users = read_users()
    if not any(u["email"].lower() == email for u in users):
        users.append({
            "id": uuid.uuid4().hex, "nome": "Administrador", "email": email,
            "senha_hash": generate_password_hash(password, method="pbkdf2:sha256"),
            "funcao": "admin", "data_cadastro": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "foto_perfil": "static/images/default_avatar.png", "excluido": False
        })
        write_users(users)

ensure_database()
bootstrap_admin()

@app.route("/")
def index():
    user = current_user() if session.get("user_id") else None
    return render_template("index.html", user=public_user(user) if user else None)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        if len(nome) < 2 or not valid_email(email) or len(senha) < 8:
            flash("Informe nome válido, e-mail válido e senha com pelo menos 8 caracteres.", "danger")
            return render_template("register.html", nome=nome, email=email)
        users = read_users()
        if any(u["email"].lower() == email for u in users):
            flash("Este e-mail já está cadastrado.", "danger")
            return render_template("register.html", nome=nome, email=email)
        uid = uuid.uuid4().hex
        try:
            photo = save_photo(request.files.get("foto_perfil"), uid)
        except ValueError as e:
            flash(str(e), "danger")
            return render_template("register.html", nome=nome, email=email)
        users.append({
            "id": uid, "nome": nome, "email": email,
            "senha_hash": generate_password_hash(senha, method="pbkdf2:sha256"),
            "funcao": "comum", "data_cadastro": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "foto_perfil": photo or "static/images/default_avatar.png", "excluido": False
        })
        write_users(users)
        flash("Cadastro realizado! Entre com seu e-mail e senha.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        user = next((u for u in read_users() if u["email"].lower() == email and not u.get("excluido", False)), None)
        if user and check_password_hash(user["senha_hash"], senha):
            session.clear()
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            session["funcao"] = user["funcao"]
            flash("Bem-vindo(a) de volta!", "success")
            return redirect(url_for("index"))
        flash("E-mail ou senha incorretos.", "danger")
        return render_template("login.html", email=email)
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Você saiu da sua conta.", "success")
    return redirect(url_for("index"))

@app.route("/perfil")
@login_required
def profile():
    return render_template("profile.html", user=public_user(current_user()))

@app.route("/perfil/editar", methods=["GET", "POST"])
@login_required
def edit_profile():
    user = current_user()
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        if len(nome) < 2 or not valid_email(email):
            flash("Confira o nome e o e-mail informados.", "danger")
            return render_template("editar_usuario.html", user=public_user(user))
        users = read_users()
        if any(u["id"] != user["id"] and u["email"].lower() == email for u in users):
            flash("Este e-mail já está em uso.", "danger")
            return render_template("editar_usuario.html", user=public_user(user))
        user["nome"], user["email"] = nome, email
        if senha:
            if len(senha) < 8:
                flash("A nova senha deve ter pelo menos 8 caracteres.", "danger")
                return render_template("editar_usuario.html", user=public_user(user))
            user["senha_hash"] = generate_password_hash(senha, method="pbkdf2:sha256")
        try:
            photo = save_photo(request.files.get("foto_perfil"), user["id"])
        except ValueError as e:
            flash(str(e), "danger")
            return render_template("editar_usuario.html", user=public_user(user))
        if photo:
            user["foto_perfil"] = photo
        write_users(users)
        session["email"] = email
        flash("Perfil atualizado com sucesso.", "success")
        return redirect(url_for("profile"))
    return render_template("editar_usuario.html", user=public_user(user))

@app.route("/perfil/excluir", methods=["POST"])
@login_required
def delete_own_account():
    user = current_user()
    users = read_users()
    if user["funcao"] == "admin" and sum(1 for u in users if u.get("funcao") == "admin" and not u.get("excluido")) <= 1:
        flash("Não é possível excluir a última conta administradora.", "danger")
        return redirect(url_for("edit_profile"))
    user["excluido"] = True
    write_users(users)
    session.clear()
    flash("Sua conta foi desativada.", "success")
    return redirect(url_for("index"))

@app.route("/admin")
@admin_required
def admin_dashboard():
    users = read_users()
    ativos = [u for u in users if not u.get("excluido", False)]
    return render_template("admin_dashboard.html",
        users=[public_user(u) for u in users],
        total=len(users), ativos=len(ativos), admins=sum(1 for u in ativos if u["funcao"] == "admin"))

@app.route("/admin/usuarios/criar", methods=["POST"])
@admin_required
def admin_create():
    nome = request.form.get("nome", "").strip()
    email = request.form.get("email", "").strip().lower()
    senha = request.form.get("senha", "")
    funcao = request.form.get("funcao", "comum")
    if len(nome) < 2 or not valid_email(email) or len(senha) < 8 or funcao not in ("comum", "admin"):
        flash("Dados inválidos. A senha deve ter ao menos 8 caracteres.", "danger")
        return redirect(url_for("admin_dashboard"))
    users = read_users()
    if any(u["email"].lower() == email for u in users):
        flash("E-mail já cadastrado.", "danger")
        return redirect(url_for("admin_dashboard"))
    uid = uuid.uuid4().hex
    users.append({"id": uid, "nome": nome, "email": email,
        "senha_hash": generate_password_hash(senha, method="pbkdf2:sha256"),
        "funcao": funcao, "data_cadastro": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "foto_perfil": "static/images/default_avatar.png", "excluido": False})
    write_users(users)
    flash("Usuário criado.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/usuarios/<uid>/status", methods=["POST"])
@admin_required
def admin_toggle(uid):
    users = read_users()
    target = find_user(users, uid)
    if not target:
        abort(404)
    activate = request.form.get("acao") == "reativar"
    if not activate and target["funcao"] == "admin" and not target["excluido"]:
        if sum(1 for u in users if u["funcao"] == "admin" and not u["excluido"]) <= 1:
            flash("Não é possível excluir a última conta administradora.", "danger")
            return redirect(url_for("admin_dashboard"))
    target["excluido"] = not activate
    write_users(users)
    flash("Status da conta atualizado.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/usuarios/<uid>/funcao", methods=["POST"])
@admin_required
def admin_role(uid):
    users = read_users()
    target = find_user(users, uid)
    role = request.form.get("funcao")
    if not target or role not in ("comum", "admin"):
        abort(400)
    if target["id"] == session["user_id"] and role != "admin":
        flash("Você não pode remover sua própria função administrativa.", "danger")
    elif target["funcao"] == "admin" and role == "comum" and not target["excluido"] and sum(1 for u in users if u["funcao"] == "admin" and not u["excluido"]) <= 1:
        flash("O sistema precisa manter pelo menos um administrador ativo.", "danger")
    else:
        target["funcao"] = role
        write_users(users)
        flash("Função atualizada.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/imc", methods=["POST"])
def calculate_bmi():
    try:
        peso = float(request.form.get("peso", "").replace(",", "."))
        altura = float(request.form.get("altura", "").replace(",", "."))
        if not (20 <= peso <= 350 and 0.8 <= altura <= 2.5):
            raise ValueError()
    except ValueError:
        flash("Informe peso entre 20 e 350 kg e altura entre 0,80 e 2,50 m.", "danger")
        return redirect(url_for("index") + "#calculadora")
    imc = peso / (altura ** 2)
    if imc < 18.5: classificacao = "Abaixo do peso"
    elif imc < 25: classificacao = "Peso adequado"
    elif imc < 30: classificacao = "Sobrepeso"
    elif imc < 35: classificacao = "Obesidade grau I"
    elif imc < 40: classificacao = "Obesidade grau II"
    else: classificacao = "Obesidade grau III"
    return render_template("imc_result.html", imc=round(imc, 1), classificacao=classificacao, peso=peso, altura=altura)

@app.errorhandler(401)
def unauthorized(_):
    return render_template("error.html", code=401, message="Você precisa entrar na sua conta para acessar esta página."), 401

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="Esta área é exclusiva para administradores."), 403

@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="A página solicitada não foi encontrada."), 404

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
