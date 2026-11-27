#!/usr/bin/env bash
# Instala o UCALL MFA num servidor Linux (systemd + Python 3.10+).
# Uso, a partir da pasta extraída do pacote:
#   sudo bash deploy/linux/install.sh
# Não sobrescreve mfa.db nem /etc/ucall-mfa/ucall-mfa.env se já existirem.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute como root (sudo bash deploy/linux/install.sh)."
  exit 1
fi
command -v python3 >/dev/null || { echo "python3 não encontrado."; exit 1; }

PKG="$(cd "$(dirname "$0")/../.." && pwd)"
DEST=/opt/ucall-mfa
ETC=/etc/ucall-mfa
ENVF="$ETC/ucall-mfa.env"

# utilizador de serviço sem login
id ucall-mfa >/dev/null 2>&1 || useradd --system --home-dir "$DEST" --shell /usr/sbin/nologin ucall-mfa

mkdir -p "$DEST" "$ETC"

# código e ficheiros (a base de dados e o ambiente existentes são preservados)
cp -a "$PKG/app" "$PKG/mfa_launcher.py" "$PKG/requirements.txt" "$DEST/"
cp -a "$PKG/agent" "$DEST/"
cp -a "$PKG/certs" "$DEST/"
if [ ! -f "$DEST/mfa.db" ] && [ -f "$PKG/mfa.db" ]; then
  cp -a "$PKG/mfa.db" "$DEST/"
fi

# dependências num ambiente virtual próprio
python3 -m venv "$DEST/venv"
# só dependências de execução (o pytest é para testes e não corre em produção)
grep -viE '^pytest' "$DEST/requirements.txt" > "$DEST/requirements-servico.txt"
if [ -d "$PKG/wheels" ]; then
  # instalação offline: pacotes já incluídos no pacote (pasta wheels/)
  "$DEST/venv/bin/pip" install --quiet --no-index --find-links "$PKG/wheels" -r "$DEST/requirements-servico.txt"
else
  "$DEST/venv/bin/pip" install --quiet -r "$DEST/requirements-servico.txt"
fi

chown -R ucall-mfa:ucall-mfa "$DEST"
chmod 750 "$DEST"
chmod 700 "$DEST/certs"
chmod 600 "$DEST/certs/key.pem"
[ -f "$DEST/mfa.db" ] && chmod 600 "$DEST/mfa.db"

# ambiente do serviço (segredos): só root escreve; o serviço lê pelo grupo
if [ ! -f "$ENVF" ]; then
  umask 077
  read -rsp "Chave de API de administração (consola): " ADMIN_KEY; echo
  read -rsp "Chave do agente Windows (LOGON_AGENT_KEY, igual ao AgentKey dos servidores): " AGENT_KEY; echo
  if [ -z "$ADMIN_KEY" ] || [ "${#AGENT_KEY}" -lt 24 ]; then
    echo "A chave de administração não pode ser vazia e a do agente tem de ter pelo menos 24 caracteres."
    exit 1
  fi
  # awk com ENVIRON: os segredos não passam por expressões sed (caracteres especiais)
  ADMIN_KEY="$ADMIN_KEY" AGENT_KEY="$AGENT_KEY" awk -F= -v OFS== '
    $1 == "ADMIN_API_KEY"    { $2 = ENVIRON["ADMIN_KEY"] }
    $1 == "LOGON_AGENT_KEY"  { $2 = ENVIRON["AGENT_KEY"] }
    { print }' "$PKG/deploy/linux/ucall-mfa.env.exemplo" > "$ENVF"
  chown root:ucall-mfa "$ENVF"
  chmod 640 "$ENVF"
  unset ADMIN_KEY AGENT_KEY
  echo "Criado $ENVF. Edite-o para definir RADIUS_CLIENTS e as variáveis do AD."
else
  echo "Mantido $ENVF existente."
fi

install -m 644 "$PKG/deploy/linux/ucall-mfa.service" /etc/systemd/system/ucall-mfa.service
systemctl daemon-reload
systemctl enable ucall-mfa >/dev/null
systemctl restart ucall-mfa

sleep 5
systemctl --no-pager --lines=5 status ucall-mfa || true
echo
echo "Consola: https://<IP-deste-servidor>:8443/admin"
echo "Portas a abrir na firewall: TCP 8443 (consola/agentes) e UDP 1812 (RADIUS)."
echo "Registos: journalctl -u ucall-mfa -f"
