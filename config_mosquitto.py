import os
import subprocess

# Diretório base onde todos os arquivos serão criados
BASE_DIR = os.path.expanduser("~/mqtt_secure")

# Pasta para armazenar certificados TLS
CERTS_DIR = os.path.join(BASE_DIR, "certs")

# Arquivo que armazenará usuparios e senha
PASSWD_FILE = os.path.join(BASE_DIR, "passwd")

# Cria a pasta de certificados (se não existir)
os.makedirs(CERTS_DIR, exist_ok=True)

# Função auxiliar para executar comandos do sistema
def run(command):
    subprocess.run(command, shell=True, check=True)

# ==================== TLS  ====================

# Gerar chave privada da Autoridade Certificadora (CA)
run(f"openssl genrsa -out {CERTS_DIR}/ca.key 2048")

# Gerar certificado da CA (autoassinado)
run(f"openssl req -x509 -new -nodes -key {CERTS_DIR}/ca.key -sha256 -days 365 \
-out {CERTS_DIR}/ca.crt -subj '/CN=MQTT-CA'")

# Gerar chave privada do servidor (Mosquitto)
run(f"openssl genrsa -out {CERTS_DIR}/server.key 2048")

# Cria requisição de certificado (CRS)
run(f"openssl req -new -key {CERTS_DIR}/server.key -out {CERTS_DIR}/server.csr \
-subj '/CN=localhost'")

# Assina o certificado do servidor com a CA
run(f"openssl x509 -req -in {CERTS_DIR}/server.csr \
-CA {CERTS_DIR}/ca.crt -CAkey {CERTS_DIR}/ca.key -CAcreateserial \
-out {CERTS_DIR}/server.crt -days 365 -sha256")

print("Criando usuario MQTT...")

# Cria usuário e senha (arquivo criptografado)
run(f"mosquitto_passwd -b -c {PASSWD_FILE} esp32 1234")

# Caminho do arquivo de configuração
config_path = os.path.join(BASE_DIR, "mosquitto.conf")

# Conteúdo do arquivo de configuração
config_content = f"""
listener 8883

# TLS
cafile {CERTS_DIR}/ca.crt
certfile {CERTS_DIR}/server.crt
keyfile {CERTS_DIR}/server.key

# Autenticação
allow_anonymous false
password_file {PASSWD_FILE}

# Logs (somente erros)
log_dest file {BASE_DIR}/mosquitto.log
log_type error
"""

# Cria o arquivo de configuração
with open(config_path, "w") as f:
    f.write(config_content)

print(f"Configuração criada em {config_path}")

# Reinicia o serviço Mosquitto
print("Reiniciando serviço Mosquitto...")
run("sudo systemctl restart mosquitto")

print("Configuração concluída!")
