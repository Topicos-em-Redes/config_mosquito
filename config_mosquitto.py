import os
import socket
import shutil
import subprocess

# ===========================================================================
# Caminhos
# ===========================================================================
# Diretório de trabalho do usuário: aqui ficam os artefatos gerados
# (CA, certificados, passwd, mosquitto.conf e bundles por cliente). Isso
# facilita inspeção/versionamento e também permite distribuir os bundles
# para os clientes (ESP32, monitor, bridges, etc.) sem mexer em /etc.
WORK_DIR = os.path.expanduser("~/mqtt_secure")
WORK_CERTS_DIR = os.path.join(WORK_DIR, "certs")
WORK_PASSWD = os.path.join(WORK_DIR, "passwd")
WORK_CONF = os.path.join(WORK_DIR, "mosquitto.conf")
WORK_CLIENTS_DIR = os.path.join(WORK_DIR, "clients")

# Caminhos do sistema realmente usados pelo broker mosquitto.
# O mosquitto.conf padrão do Debian/Ubuntu já faz `include_dir
# /etc/mosquitto/conf.d`, então basta deixar nosso arquivo lá que ele é
# carregado automaticamente no próximo restart.
SYSTEM_DIR = "/etc/mosquitto"
SYSTEM_BASE = os.path.join(SYSTEM_DIR, "mqtt_secure")
SYSTEM_CERTS_DIR = os.path.join(SYSTEM_BASE, "certs")
SYSTEM_PASSWD = os.path.join(SYSTEM_BASE, "passwd")
SYSTEM_CONF = os.path.join(SYSTEM_DIR, "conf.d", "mqtt_secure.conf")
SYSTEM_LOG = "/var/log/mosquitto/mqtt_secure.log"

# ===========================================================================
# Lista de clientes que vão se conectar ao broker.
# - cn:       Common Name do certificado (e também identidade no MQTT)
# - password: senha usada no password_file do mosquitto
# Para que o broker confirme as credenciais, cada cliente recebe seu próprio
# certificado assinado pela CA (mTLS) + um par usuário/senha.
# ===========================================================================
CLIENTS = [
    {"cn": "esp32",       "password": "1234"},   # ESP32 (rain_sensor)
    {"cn": "local_db",    "password": "1234"},   # bridge para banco local
    {"cn": "firebase_db", "password": "1234"},   # bridge para Firebase
    {"cn": "monitor",     "password": "1234"},   # monitor em tempo real
]


# ===========================================================================
# Helpers
# ===========================================================================
def run(command: str, *, sudo: bool = False, check: bool = True) -> subprocess.CompletedProcess:
    """Executa um comando do sistema, opcionalmente como root."""
    if sudo:
        command = f"sudo {command}"
    return subprocess.run(command, shell=True, check=check)


def issue_client_cert(cn: str) -> None:
    """Emite um par chave/certificado de cliente assinado pela CA local."""
    run(f"openssl genrsa -out {WORK_CERTS_DIR}/{cn}.key 2048")
    run(
        f"openssl req -new -key {WORK_CERTS_DIR}/{cn}.key "
        f"-out {WORK_CERTS_DIR}/{cn}.csr -subj '/CN={cn}'"
    )
    run(
        f"openssl x509 -req -in {WORK_CERTS_DIR}/{cn}.csr "
        f"-CA {WORK_CERTS_DIR}/ca.crt -CAkey {WORK_CERTS_DIR}/ca.key -CAcreateserial "
        f"-out {WORK_CERTS_DIR}/{cn}.crt -days 365 -sha256"
    )


def restart_mosquitto() -> None:
    """Reinicia o broker tentando sysv (`service`) e depois systemd."""
    print("Reiniciando serviço Mosquitto...")
    for cmd in ("service mosquitto restart", "systemctl restart mosquitto"):
        try:
            run(cmd, sudo=True)
            return
        except subprocess.CalledProcessError:
            continue
    print(
        "Não foi possível reiniciar o mosquitto automaticamente. "
        "Reinicie manualmente (ex.: `sudo service mosquitto restart`)."
    )


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 1))
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip


# ===========================================================================
# 1) Gerar artefatos no diretório de trabalho do usuário
# ===========================================================================
os.makedirs(WORK_CERTS_DIR, exist_ok=True)

# ---------- TLS: CA + servidor ----------
run(f"openssl genrsa -out {WORK_CERTS_DIR}/ca.key 2048")
run(
    f"openssl req -x509 -new -nodes -key {WORK_CERTS_DIR}/ca.key -sha256 -days 365 "
    f"-out {WORK_CERTS_DIR}/ca.crt -subj '/CN=MQTT-CA'"
)

# Cert do servidor COM Subject Alternative Name (SAN).
# Sem SAN, clientes modernos (paho/Python ssl, ESP32, etc.) recusam validar
# o IP do broker mesmo quando ele aparece no CN -> exigem IP/DNS dentro do
# SAN, conforme RFC 6125. Geramos um pequeno arquivo de configuração para
# o openssl com a lista de nomes/IPs aceitáveis para este broker.
server_ip = get_local_ip()
server_san_entries = [
    f"IP:{server_ip}",
    "IP:127.0.0.1",
    "DNS:localhost",
    "DNS:mosquitto",
]
server_san_conf = (
    "[req]\n"
    "distinguished_name = dn\n"
    "req_extensions = v3_req\n"
    "prompt = no\n"
    "[dn]\n"
    f"CN = {server_ip}\n"
    "[v3_req]\n"
    f"subjectAltName = {','.join(server_san_entries)}\n"
)
server_san_path = os.path.join(WORK_CERTS_DIR, "server_san.cnf")
with open(server_san_path, "w") as f:
    f.write(server_san_conf)

run(f"openssl genrsa -out {WORK_CERTS_DIR}/server.key 2048")
run(
    f"openssl req -new -key {WORK_CERTS_DIR}/server.key "
    f"-out {WORK_CERTS_DIR}/server.csr -config {server_san_path}"
)
run(
    f"openssl x509 -req -in {WORK_CERTS_DIR}/server.csr "
    f"-CA {WORK_CERTS_DIR}/ca.crt -CAkey {WORK_CERTS_DIR}/ca.key -CAcreateserial "
    f"-out {WORK_CERTS_DIR}/server.crt -days 365 -sha256 "
    f"-extensions v3_req -extfile {server_san_path}"
)

# ---------- Certificados dos clientes (mTLS) ----------
print("Gerando certificados de cliente...")
for client in CLIENTS:
    print(f"  - {client['cn']}")
    issue_client_cert(client["cn"])

# ---------- Usuários / senhas ----------
print("Criando usuarios MQTT...")
if os.path.exists(WORK_PASSWD):
    os.remove(WORK_PASSWD)
for index, client in enumerate(CLIENTS):
    create_flag = "-c " if index == 0 else ""
    run(
        f"mosquitto_passwd -b {create_flag}{WORK_PASSWD} "
        f"{client['cn']} {client['password']}"
    )

# ---------- Arquivo de configuração do broker ----------
# Os caminhos apontam para os destinos de SISTEMA, pois é de lá que o
# mosquitto irá ler depois do restart.
config_content = f"""# Gerado automaticamente por config_mosquitto.py
listener 8883

# TLS
cafile {SYSTEM_CERTS_DIR}/ca.crt
certfile {SYSTEM_CERTS_DIR}/server.crt
keyfile {SYSTEM_CERTS_DIR}/server.key

# mTLS: exige certificado do cliente assinado pela CA acima.
require_certificate true

# Autenticação
allow_anonymous false
password_file {SYSTEM_PASSWD}

# Logs (somente erros)
# log_dest file {SYSTEM_LOG}
# log_type error
"""

with open(WORK_CONF, "w") as f:
    f.write(config_content)
print(f"Configuração gerada em {WORK_CONF}")

# ---------- Bundles por cliente (CA + cert + key) ----------
os.makedirs(WORK_CLIENTS_DIR, exist_ok=True)
ca_cert_src = os.path.join(WORK_CERTS_DIR, "ca.crt")
for client in CLIENTS:
    cn = client["cn"]
    client_dir = os.path.join(WORK_CLIENTS_DIR, cn)
    os.makedirs(client_dir, exist_ok=True)
    shutil.copyfile(ca_cert_src, os.path.join(client_dir, "ca.crt"))
    for ext in ("crt", "key"):
        shutil.copyfile(
            os.path.join(WORK_CERTS_DIR, f"{cn}.{ext}"),
            os.path.join(client_dir, f"{cn}.{ext}"),
        )

# ===========================================================================
# 2) Instalar artefatos onde o mosquitto efetivamente lê
# ===========================================================================
# Precisamos de sudo a partir daqui: copiamos só o que o broker precisa
# (CA, cert/chave do servidor, passwd e a conf), com permissões corretas
# para que o usuário `mosquitto` consiga ler. As chaves dos clientes ficam
# apenas em $WORK_DIR/clients/<cn>/ para distribuição.
print(f"Instalando arquivos do broker em {SYSTEM_BASE} ...")
run(f"mkdir -p {SYSTEM_CERTS_DIR}", sudo=True)
run(f"mkdir -p {os.path.dirname(SYSTEM_CONF)}", sudo=True)

run(f"cp {WORK_CERTS_DIR}/ca.crt {SYSTEM_CERTS_DIR}/ca.crt", sudo=True)
run(f"cp {WORK_CERTS_DIR}/server.crt {SYSTEM_CERTS_DIR}/server.crt", sudo=True)
run(f"cp {WORK_CERTS_DIR}/server.key {SYSTEM_CERTS_DIR}/server.key", sudo=True)
run(f"cp {WORK_PASSWD} {SYSTEM_PASSWD}", sudo=True)
run(f"cp {WORK_CONF} {SYSTEM_CONF}", sudo=True)

# Permissões: dono = mosquitto, somente leitura para o grupo onde for seguro,
# e nada para outros usuários nas chaves/passwd.
run(f"chown -R mosquitto:mosquitto {SYSTEM_BASE}", sudo=True)
run(f"chmod 750 {SYSTEM_BASE} {SYSTEM_CERTS_DIR}", sudo=True)
run(f"chmod 640 {SYSTEM_CERTS_DIR}/server.key {SYSTEM_PASSWD}", sudo=True)
run(f"chmod 644 {SYSTEM_CERTS_DIR}/ca.crt {SYSTEM_CERTS_DIR}/server.crt", sudo=True)
run(f"chown root:root {SYSTEM_CONF}", sudo=True)
run(f"chmod 644 {SYSTEM_CONF}", sudo=True)

print(f"Configuração instalada em {SYSTEM_CONF}")
print(f"Material do broker em {SYSTEM_BASE}")

# ===========================================================================
# 3) Reiniciar o broker
# ===========================================================================
restart_mosquitto()

print("Configuração concluída!")
print(f"Bundles por cliente em {WORK_CLIENTS_DIR}/<cn>/  (ca.crt + <cn>.crt + <cn>.key)")
