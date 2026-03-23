import os

# No desenvolvimento carrega o arquivo .env se tiver
if os.getenv("FLASK_ENV") == "development":
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        print("Python-dotenv não está omstaçado. Ignorando .env")

# Centraliza validação de variáveis
def validate_env(var_name, production_only=True):
    """ Valida se uma variável de ambiente está definida em produção """

    value = os.getenv(var_name)
    if production_only and os.getenv("FLASK_ENV") == "production" and not value:
        raise ValueError(f"A variável de ambiente {var_name} precisa ser definida em produção")
    return value

# Configurações de ambiente
class Config:
    """ Configuração para todos os ambientes """

    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_USER = os.getenv("MYSQL_USER")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD")
    MYSQL_DB = os.getenv("MYSQL_DB", "development")
    MYSQL_CURSORCLASS = os.getenv("MYSQL_CURSORCLASS", "DictCursor")

    # Secret Key
    SECRET_KEY = os.getenv("SECRET_KEY")
    if not SECRET_KEY and os.getenv("FLASK_ENV") == "production":
        raise ValueError("SECRET_KEY precisa ser definida em produção")
    
    # Em produção valida as credenciais do banco de dados
    if (not MYSQL_USER or not MYSQL_PASSWORD) and os.getenv("FLASK_ENV") == "production":
        raise ValueError("Credenciais do banco de dados precisam ser definidas na produção")

    # Configuções de sessões e segurança
    TESTING = False
    SESSION_COOKIES_SECURE = os.getenv("FLASK_ENV") == "production"
    PERMANENT_SESSION_LIFETIME = int(os.getenv("PERMANENT_SESSION_LIFETIME", 3600))

class DevelopmentConfig(Config):
    DEBUG = True
    TESTING = True

class ProductionConfig(Config):
    DEBUG = False
    TESTING = False

# Retorna variável de ambiente automaticamente
def get_config():
    env = os.getenv("FLASK_ENV", "developmente").lower()
    if env == "production":
        return ProductionConfig
    else:
        return DevelopmentConfig