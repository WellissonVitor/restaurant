import os

from config import get_config
from datetime import datetime
from flask import Flask, jsonify, render_template, redirect, flash, url_for, request
from flask_login import LoginManager, login_user, login_required, logout_user, current_user, UserMixin
from flask_wtf.csrf import CSRFProtect
from MySQLdb import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash


from helpers import FormLogin, FormRegistro, FormPost, FormTrocar_Senha, FormExcluir_Depoimento, FormExcluir_Evento, FormAmbiente, FormReserva, configure_db, admin_required, logout_required, salvar_arquivo

# Configura aplicação flask e adiciona camada de segurança
app = Flask(__name__)

# Aplica configurações de ambiente
app.config.from_object(get_config())

csrf = CSRFProtect(app)

# Conecta ao banco de dados
mysql = configure_db(app)

# Configura funções de login
login_manager = LoginManager(app)
login_manager.login_view = "/"
login_manager.login_message = "Você precisa estar logado para acessar esta página."
login_manager.login_message_category = "warning"

# Passa usuário e o formulário de login para todos os templates
@app.context_processor
def passar_dados():
    return {
        'current_user': current_user,
        'form_login': FormLogin(),
    }

# Cria classe de usuário
class User(UserMixin):
    def __init__(self, id, papel):
        self.id = id
        self.papel = papel
    
    def is_admin(self):
        return self.papel == "admin"

# Carrega o usuário com base no ID
@login_manager.user_loader
def load_user(user_id):
    try:
        with mysql.connection.cursor() as db:
            db.execute("SELECT id, papel FROM usuarios WHERE id = %s", (user_id,))
            usuario = db.fetchone()
        if not usuario:
            return None
        return User(id=usuario["id"], papel=usuario["papel"])
    except Exception:
        return None

# Configura pastas de arquivos
EVENTOS_FOLDER = os.path.join('static', 'eventos')
DEPOIMENTOS_FOLDER = os.path.join('static', 'depoimentos')
app.config['EVENTOS_FOLDER'] = EVENTOS_FOLDER
app.config['DEPOIMENTOS_FOLDER'] = DEPOIMENTOS_FOLDER
os.makedirs(EVENTOS_FOLDER, exist_ok=True)
os.makedirs(DEPOIMENTOS_FOLDER, exist_ok=True)

@app.route("/", methods=["GET"])
def index():
    """ Carrega a página principal """
    try:
        with mysql.connection.cursor() as db:
            db.execute("SELECT id, arquivo, mime FROM eventos ORDER BY id DESC")
            eventos = db.fetchall()

            db.execute("SELECT id, arquivo, mime FROM depoimentos ORDER BY id DESC")
            depoimentos = db.fetchall()
    except Exception:
        eventos, depoimentos = [], []

    return render_template("index.html", eventos=eventos, depoimentos=depoimentos)

@app.route("/login", methods=["GET", "POST"])
@logout_required
def login():
    """ Realiza Login do usuário """

    # Pega classe de formulário para login
    form_login = FormLogin()

    if request.method == "POST":
        if form_login.validate_on_submit():
            # Pega informações de validação
            email = form_login.email.data
            senha = form_login.senha.data
            lembrar = form_login.lembrar.data

            # Pega os dados de usuario
            try:
                with mysql.connection.cursor() as db:
                    db.execute("SELECT id, senha_hash, papel FROM usuarios WHERE email = %s", (email,))
                    usuario_db = db.fetchone()
            except Exception as e:
                return jsonify({"status": "error", "message": "Erro interno, tente novamente mais tarde"})

            # Confere se o usuário existe e a senha bate e loga o usuário
            if usuario_db and check_password_hash(usuario_db["senha_hash"], senha):
                usuario = User(usuario_db["id"], usuario_db["papel"])
                login_user(usuario, remember=lembrar)
                return jsonify({"status": "success", "message": "Bem vindo"})
            else:        
                # Retorna erro se senha ou email não baterem
                return jsonify({"status": "error", "message": "Email ou senha incorretos"})
            
        # Caso a validação do WTForms falhe, retorna os erros por campo
        errors = {field: msgs for field, msgs in form_login.errors.items()}
        return jsonify({"status": "error", "errors": errors})

    # Se estiver carregando a página de login
    return render_template("login.html")

@app.route("/registro", methods=["GET", "POST"])
@logout_required
def registro():
    """ Carrega a página de registro """

    # Recebe classe de validação de registro
    form_registro = FormRegistro()

    # Se o usuário se registrar
    if request.method == "POST":
        if form_registro.validate_on_submit():
            # Armazena e valida os dados digitados pelo usuário
            nome = form_registro.nome.data
            email = form_registro.email.data
            telefone = form_registro.telefone.data
            senha = form_registro.senha.data

            # Criptografa a senha
            senha_hash = generate_password_hash(senha)

            # Cadastra usuário e manuseia erros de cadastros simutâneos
            try:                
                with mysql.connection.cursor() as db:
                    # Confere se usuário já existe e retorna erro se sim
                    db.execute("SELECT id FROM usuarios WHERE email = %s", (email,))
                    if db.fetchone():
                        flash("Email já cadastrado, tente outro.", "warning")
                        return render_template("registro.html", form_registro=form_registro)
                    
                     # Registra novo usuário se não existir
                    db.execute(
                        "INSERT INTO usuarios (nome, telefone, email, senha_hash) VALUES (%s, %s, %s, %s)", (nome, telefone, email, senha_hash,)
                    )
                    mysql.connection.commit()

                    # Pega id do novo usuario para fazer o login
                    db.execute(
                        "SELECT id, papel FROM usuarios WHERE email = %s", (email,)
                    )
                    usuario_db = db.fetchone()

                # Loga o novo usuário
                usuario = User(usuario_db["id"], usuario_db["papel"])
                login_user(usuario)

                # Redireciona para página inicial
                flash("Bem Vindo!", "success")
                return redirect(url_for("index"))

            # Manuseia outros erros
            except Exception as e:
                app.logger.error(f"Erro ao registrar usuário ({email}): {e}")
                flash("Erro ao registrar. Tente novamente", "danger")
        
    # Se o usuário carregou a página de registro
    return render_template("registro.html", form_registro=form_registro)

@app.route("/trocar_senha", methods=["GET", "POST"])
@login_required
def trocar_senha():
    """ Troca a senha do usuário """

    # Recebe classe de validação para trocar senha
    form_trocar_senha = FormTrocar_Senha()

    # Se o usuário estiver tentando trocar de senha
    if request.method == "POST" and form_trocar_senha.validate_on_submit():
        # Pega e valida os dados digitados pelo usuário
        senha_atual = form_trocar_senha.senha.data
        nova_senha = form_trocar_senha.nova_senha.data

        # Gera nova senha hash
        nova_senha_hash = generate_password_hash(nova_senha)

        # Pega dados do usuário
        try:
            with mysql.connection.cursor() as db:
                db.execute(
                    "SELECT senha_hash FROM usuarios WHERE id = %s", (current_user.id,)
                )
                usuario = db.fetchone()

            # Confere se as senha batem e troca a senha, manda mensagem de erro se não baterem
            if not usuario or not check_password_hash(usuario["senha_hash"], senha_atual):
                flash("Senha incorreta", "warning")
                return render_template("trocar_senha.html", form_trocar_senha=form_trocar_senha)

            # Insere nova senha no banco de dados
            with mysql.connection.cursor() as db:
                db.execute(
                    "UPDATE usuarios SET senha_hash = %s WHERE id = %s", (nova_senha_hash, current_user.id,)
                )
                mysql.connection.commit()

            flash("Senha alterada com sucesso", "success")
            return redirect("/")
        except Exception as e:
            flash("Erro ao alterar senha, tente novamente", "warning")
            return render_template("trocar_senha.html", form_trocar_senha=form_trocar_senha)
    
    return render_template("trocar_senha.html", form_trocar_senha=form_trocar_senha)

@app.route("/logout")
@login_required
def logout():
    """ Desloga o usuario """

    # Tira o usuário da sessão e retorna para página inicial
    logout_user()
    flash("Logout realizado com sucesso", "success")
    return redirect("/")

@app.route("/administrativo", methods=["GET", "POST"])
@admin_required
def administrativo():
    """ Area administrativa """

    # Recebe classe de formulário para cadastro de eventos e depoimentos
    form_evento = FormPost()
    form_depoimento = FormPost()

    # Exclui resevas vencidas
    with mysql.connection.cursor() as db:
        db.execute(
            "DELETE FROM reservas WHERE data_hora < %s", (datetime.now(),)
        )
        mysql.connection.commit()

    # Posta eventos e depoimentos
    if request.method == "POST":
        # Processa o evento
        if 'evento' in request.form and form_evento.validate_on_submit():
            if salvar_arquivo(form_evento, app.config["EVENTOS_FOLDER"], "eventos", mysql):
                flash("Evento postado com sucesso!", "success")
            else:
                flash("Erro ao postar o evento. Tente novamente", "warning")

        # Processa o depoimento
        elif 'depoimento' in request.form and form_depoimento.validate_on_submit():
            if salvar_arquivo(form_depoimento, app.config["DEPOIMENTOS_FOLDER"], "depoimentos", mysql):
                flash("Depoimento postado com sucesso!", "success")
            else:
                flash("Erro ao postar depoimento. Tente novamente", "warning")
        
        return redirect("administrativo")
                
    # Carrega as reservas
    try:
        with mysql.connection.cursor() as db:
            db.execute(
                "SELECT nome, num_pessoas, ambiente, data_hora, aniversariante FROM reservas ORDER BY data_hora"
            )
            reservas = db.fetchall()
    except Exception:
        flash("Erro ao carregar reservas. Tente novamente", "warning")
        reservas = []

    return render_template("administrativo.html", form_evento=form_evento, form_depoimento=form_depoimento, reservas=reservas)

@app.route("/excluir_depoimento", methods=["GET", "POST"])
@admin_required
def excluir_depoimento():
    """ Exclui depoimentos previamente postados """

    # Recebe formulário para excluir depoimentos
    form_excluir_depoimento = FormExcluir_Depoimento()

    # Pega o caminho e id dos arquivos de depoimento do banco de dados
    with mysql.connection.cursor() as db:
        db.execute(
            "SELECT id, arquivo FROM depoimentos ORDER BY id"
        )
        depoimentos = db.fetchall()

    # Se estiver apagando um depoimento
    if request.method == "POST" and form_excluir_depoimento.validate_on_submit():
        depoimento_id = request.form.get("depoimento_id")

        # Apaga do banco de dados
        try:
            with mysql.connection.cursor() as db:
                # Busca depoimentos no banco de dados
                db.execute(
                    "SELECT arquivo FROM depoimentos WHERE id = %s", (depoimento_id,)
                )
                arquivo = db.fetchone()
                if not arquivo:
                    flash("Depoimento não encontrado.", "warning")
                    return redirect("/excluir_depoimento")
                
                # Delete do banco de dados
                db.execute(
                    "DELETE FROM depoimentos WHERE id = %s", (depoimento_id,)
                )
                mysql.connection.commit()

            # Apaga arquivo da pasta
            filename = arquivo["arquivo"]
            filepath = os.path.join(app.config["DEPOIMENTOS_FOLDER"],filename)
            if filepath.startswith(os.path.abspath(app.config["DEPOIMENTOS_FOLDER"])) and os.path.exists(filepath):
                os.remove(filepath)
                flash("Depoimento excluído com sucesso", "success")

        except Exception:
            flash("Erro ao excluir depoimento. Tente novamente", "warning")

        return redirect("/excluir_depoimento")
    
    # Se estiver carregando a página
    with mysql.connection.cursor() as db:
        db.execute(
            "SELECT id, arquivo FROM depoimentos"
        )
        depoimentos = db.fetchall()
    return render_template("excluir_depoimento.html", depoimentos=depoimentos, form_excluir_depoimento=form_excluir_depoimento)

@app.route("/excluir_evento", methods=["GET", "POST"])
@admin_required
def excluir_evento():
    """ Exclui eventos previamente postados """

    form_excluir_evento = FormExcluir_Evento()

    # Se estiver apagando um evento
    if request.method == "POST" and form_excluir_evento.validate_on_submit():
        evento_id = request.form.get("evento_id")

        try:
            with mysql.connection.cursor() as db:
                # Busca evento no banco
                db.execute(
                    "SELECT arquivo FROM eventos WHERE id = %s", (evento_id,)
                )
                arquivo = db.fetchone()
                if not arquivo:
                    flash("Evento não encontrado. Tente novamente", "warning")
                    return redirect("/excluir evento")

                # Deleta do banco de dados
                db.execute(
                    "DELETE FROM eventos WHERE id = %s", (evento_id,)
                )
                mysql.connection.commit()
            
            # Apaga arquivo da pasta
            filename = arquivo["arquivo"]
            filepath = os.path.abspath(os.path.join(app.config["EVENTOS_FOLDER"], filename))
            if filepath.startswith(os.path.abspath(app.config["EVENTOS_FOLDER"])) and os.path.exists(filepath):
                os.remove(filepath)
            
            flash("Eventos excluído com sucesso", "success")

        except Exception:
            flash("Erro ao excluir evento. Tente novamente", "warning")

        return redirect("/excluir_evento")
    
    # Se estiver carregando a página
    with mysql.connection.cursor() as db:
        db.execute(
            "SELECT id, arquivo FROM eventos"
        )
        eventos = db.fetchall()

    return render_template("excluir_evento.html", eventos=eventos, form_excluir_evento=form_excluir_evento)

@app.route("/ambiente", methods=["GET", "POST"])
def ambiente():
    """ Seleciona o ambiente da reserva"""

    # Recebe classe de validação para ambiente
    form_ambiente = FormAmbiente()

    # Se estiver reservando uma mesa
    if request.method == "POST":
        if form_ambiente.validate_on_submit():
            ambiente_escolhido = form_ambiente.ambiente_escolhido.data
            return redirect(url_for("reserva", ambiente_escolhido=ambiente_escolhido))
        else:
            flash("Ambiente inválido, tente novamente", "warning")
    return render_template("ambiente.html", form_ambiente=form_ambiente)

@app.route("/reserva", methods=["GET", "POST"])
def reserva():
    """ Cria reservas """

    # Pega os parâmetros da rota ambiente
    ambiente_escolhido = request.args.get("ambiente_escolhido")

    # Recebe classe de validação para reservas
    form_reserva = FormReserva()
    form_reserva.ambiente_escolhido.data = ambiente_escolhido

    # Depois de escolher um ambiente
    if request.method == "POST" and form_reserva.validate_on_submit():
        # Junta data e hora em um único formato
        data_hora = datetime.combine(form_reserva.data_reserva.data, form_reserva.hora_reserva.data)
        nome = form_reserva.nome.data
        num_pessoas = form_reserva.num_pessoas.data
        aniversariante = form_reserva.aniversariante.data

        # Salva informações no banco de dados
        try:
            with mysql.connection.cursor() as db:
                db.execute(
                    "INSERT INTO reservas (data_hora, nome, num_pessoas, aniversariante, ambiente) VALUES (%s, %s, %s, %s, %s)", (data_hora, nome, num_pessoas, aniversariante, ambiente_escolhido,)
                )
                mysql.connection.commit()
        except Exception:
            flash("Falha ao criar reserva, tente novamente", "warning")

        return redirect("/")
    
    return render_template("reserva.html", form_reserva=form_reserva, ambiente=ambiente)

if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"])