import os
import magic
import uuid

from datetime import datetime
from flask import jsonify, redirect, url_for, flash
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed, FileRequired
from flask_login import login_required, current_user
from flask_mysqldb import MySQL
from functools import wraps
from PIL import Image
from werkzeug.utils import secure_filename
from wtforms import StringField, PasswordField, SubmitField, BooleanField, RadioField, IntegerField, DateField, TimeField, ValidationError
from wtforms.validators import DataRequired, Email, Length, Regexp, EqualTo, AnyOf, NumberRange

from config import DevelopmentConfig

# Configura o banco de dados
def configure_db(app):
    app.config.from_object(DevelopmentConfig)

    mysql = MySQL(app)
    return mysql

# Restringe acesso as páginas administrativas
def admin_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if not current_user.is_admin():
            flash("Você precisa ser um administrador para acessar essa página", "danger")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated_function

# Restringe acesso às páginas de login e registro se já estiver logado
def logout_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if current_user.is_authenticated:
            flash("Você já está logado", "warning")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated_function

# Função genêrica pra salvar arquivos
TABELAS_VALIDAS = {"eventos", "depoimentos"}
def salvar_arquivo(form, pasta_destino, tabela, mysql):
    # Checa tabela
    if tabela not in TABELAS_VALIDAS:
        raise ValueError("Tabela inválida")
    
    # Recebe arquivo do formulário
    arquivo = form.arquivo.data

    # Garante nome seguro e único
    original_filename = secure_filename(arquivo.filename)
    unique_id = uuid.uuid4().hex
    filename = f"{unique_id}_{original_filename}"
    
    # Garante caminho seguro
    filepath = os.path.abspath(os.path.join(pasta_destino, filename))
    if not filepath.startswith(os.path.abspath(pasta_destino)):
        raise ValueError("Caminho de arquivo inválido")

    # Tenta salvar evento no banco de dados e pasta de arquivos
    try:
        arquivo.save(filepath)

        with open(filepath, "rb") as f:
            tipo_mime = magic.from_buffer(f.read(2048), mime=True)

        with mysql.connection.cursor() as db:
            db.execute(
                f"INSERT INTO {tabela} (arquivo, mime) VALUES (%s, %s)", (filename, tipo_mime,)
            )
            mysql.connection.commit()

        return True
    except Exception:
        return False

# Manuseia validação de formulários ao registrar
class FormRegistro(FlaskForm):
    nome = StringField("Nome", validators=[
        DataRequired(message="Preencha seu nome"), Length(min=2, max=50)
    ])
    telefone = StringField("Telefone", validators=[
        DataRequired(message="Preencha seu telefone"),
        Regexp(r"^\(?\d{2}\)? ?\d{4,5}-?\d{4}$", message="Telefone inválido")
    ])
    email = StringField("Email", validators=[
        DataRequired(message="Preencha seu email"),
        Email(message="E-mail inválido"),
        Length(max=100)
    ])
    senha = PasswordField("Senha", validators=[
        DataRequired(message="Preencha sua senha"),
        Length(min=6, message="A senha precisa ter pelo menos 6 caracteres"),
        EqualTo("confirmar_senha", message="As senhas não coincidem")
    ])
    confirmar_senha = PasswordField("Confirmar Senha", validators=[
        DataRequired(message="Confirme sua senha"),
        EqualTo("senha", message="As senhas não coincidem")
    ])
    lembrar = BooleanField("Lembrar de mim")
    submit = SubmitField("Registrar")

# Manuseia validação de formulários ao logar
class FormLogin(FlaskForm):
    email = StringField("Email", validators=[
        DataRequired(),
        Email(message="E-mail inválido"),
        Length(max=100)
    ])
    senha = PasswordField("Senha", validators=[
        DataRequired(message="Preencha o campo senha"),
        Length(min=6, message="A senha precisa ter pelo menos 6 caracteres")
    ])
    lembrar = BooleanField("Lembrar de mim")
    submit = SubmitField("Entrar")

# Manuseia validação de formulários ao trocar de senha
class FormTrocar_Senha(FlaskForm):
    senha = PasswordField("Senha Atual", validators=[
        DataRequired(message="Preencha o campo senha atual"),
        Length(min=6, message="Mínimo 6 caracteres")
    ])
    nova_senha = PasswordField("Nova Senha", validators=[
        DataRequired(message="Preencha o campo Nova Senha"),
        EqualTo("confirmar_senha", message="As senhas não coincidem")
    ])
    confirmar_senha = PasswordField("Confirmar Senha", validators=[
        DataRequired(message="Preencha o campo Confirmar Senha"),
        EqualTo("nova_senha", message="As senhas não coincidem")
    ])
    submit = SubmitField("Trocar Senha")


# Cria lista de extenções e arquivos permitidos
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "mp4", "mov", "avi", "mkv"}
ALLOWED_MIMES = {
    "image/jpg", "image/jpeg", "image/png", "image/gif",
    "video/mp4", "video/x-matroska", "video/x-msvideo", "video/quicktime"
}

# Manuseia validação de formulários ao cadastrar eventos
class FormPost(FlaskForm):
    arquivo = FileField("Arquivo", validators=[
        FileRequired(message="Selecione um arquivo!"),
        FileAllowed(list(ALLOWED_EXTENSIONS), "Formato inválido, apenas imagens ou vídeos permitidos")
    ])
    submit = SubmitField("Postar")

    # Confere se a imagem é realmente uma imagem
    def validate_arquivo(form, field):
        # Lida com campo vazio
        if not field.data:
            return

        # Tentar lêr os primeiros bytes para detectar o tipo MIME
        try:
            # Lê os primeiros bytes para detectar MIME
            dados_arquivo = field.data.read(2048)
            field.data.seek(0)
            mime_type = magic.from_buffer(dados_arquivo, mime=True)
        except Exception:
            raise ValidationError("Não foi possível processar o arquivo.")

        # Bloqueia tipos não permitidos
        if mime_type not in ALLOWED_MIMES:
            raise ValidationError("Apenas imagens ou vídeos são permitidos!")
        
        # Se for imagem, verifica se é válida
        if mime_type.startswith("image/"):
            try:
                img = Image.open(field.data)
                img.verify()
                field.data.seek(0)
            except Exception:
                raise ValidationError("A imagem está corrompida ou é inválida.")
            
# Manuseia validação de formulários ao excluir depoimentos
class FormExcluir_Depoimento(FlaskForm):
    submit = SubmitField("Excluir")

# Manuseia validação de formulários ao excluir eventos
class FormExcluir_Evento(FlaskForm):
    submit = SubmitField("Excluir")

# Manuseia formulário para reserva de mesas (Ambiente)
class FormAmbiente(FlaskForm):
    ambiente_escolhido = RadioField("Ambiente", choices=[
        ("Salão", "Salão"), ("Deck", "Deck"), ("Varanda", "Varanda")],
        validators=[DataRequired()]    
    )
    submit = SubmitField("Escolher")

# Manuseia formulário para a reserva de mesas
class FormReserva(FlaskForm):
    nome = StringField("Nome", validators=[
        DataRequired("Digite o nome do responsável pela reserva")
    ])
    num_pessoas = IntegerField("Número de pessoas", validators=[
        DataRequired("Escolha o número de pessoas"),
        NumberRange(min=1, message="É necessário pelo menos uma pessoa na reserva")   
    ])
    data_reserva = DateField("Qual a data da reserva?", validators=[
        DataRequired("Escolha uma data")],
        format="%Y-%m-%d"
    )
    hora_reserva = TimeField("Hora da reserva", validators=[
        DataRequired("É preciso informar a hora da reserva")],
        format="%H:%M"
    )
    ambiente_escolhido = StringField("Ambiente", validators=[
        DataRequired(),
        AnyOf(["Salão", "Deck", "Varanda"], "Selecione um ambiente válido")
    ])
    aniversariante = BooleanField("Tem aniversáriente?")
    submit = SubmitField("Reservar")


    # Validação de data
    def validate_data_reserva(form, field):
        dt = datetime.combine(form.data_reserva.data, form.hora_reserva.data)
        if dt < datetime.now():
            raise ValidationError("A data e hora da reserva não podem ser no passado.")