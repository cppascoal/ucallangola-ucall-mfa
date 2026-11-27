"""Arranque do serviço UCALL MFA como executável (ucall-mfa.exe).

Faz o mesmo que start_admin.ps1 e, se RADIUS_CLIENTS estiver definido, também o servidor RADIUS:
  - lê mfa.env ao lado do executável (só configuração; NÃO guardar chaves aqui);
  - pede a chave de administração em modo oculto, se não vier do ambiente;
  - usa certs\\cert.pem e certs\\key.pem ao lado do executável;
  - base de dados mfa.db ao lado do executável.
"""
from __future__ import annotations

import getpass
import os
import sys
import threading
from pathlib import Path


def base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def main() -> None:
    base = base_dir()
    os.chdir(base)  # caminhos relativos (certs\, mfa.db, LDAP_CA_FILE) ficam ao lado do executável
    load_env_file(base / "mfa.env")
    os.environ.setdefault("MFA_DB", str(base / "mfa.db"))
    os.environ.setdefault("MFA_AGENT_DIR", str(base / "agent" / "windows"))

    if not os.getenv("ADMIN_API_KEY"):
        key = getpass.getpass("Chave de API de administração: ").strip()
        if not key:
            raise SystemExit("A chave não pode ser vazia.")
        os.environ["ADMIN_API_KEY"] = key

    cert, key_file = base / "certs" / "cert.pem", base / "certs" / "key.pem"
    if not cert.exists() or not key_file.exists():
        raise SystemExit(f"Certificado não encontrado em {base / 'certs'} (cert.pem, key.pem).")

    # import depois de definir o ambiente (o serviço lê-o ao arrancar)
    import uvicorn
    from app.main import app

    if os.getenv("RADIUS_CLIENTS"):
        from app.radius import main as radius_main
        threading.Thread(target=radius_main, name="radius", daemon=True).start()
        print("RADIUS a arrancar (porta 1812)")

    port = int(os.getenv("MFA_PORT", "8443"))
    print(f"Consola: https://localhost:{port}/admin   (Ctrl+C para parar)")
    uvicorn.run(app, host="0.0.0.0", port=port,
                ssl_keyfile=str(key_file), ssl_certfile=str(cert))


if __name__ == "__main__":
    main()
