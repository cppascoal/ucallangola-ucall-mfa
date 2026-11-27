"""Instalador do agente UCALL MFA para Windows (ucall-mfa-agente-setup.exe).

Empacota a DLL e o script install-ucall-mfa.ps1 (testado) e executa-o com privilégios
de administrador (o executável pede elevação via manifesto --uac-admin).

Uso:
  ucall-mfa-agente-setup.exe                      (pede servidor e chave)
  ucall-mfa-agente-setup.exe /host 10.15.9.105 /key "<chave>" [/domain UCALL] [/port 8443]
  ucall-mfa-agente-setup.exe /remover
"""
from __future__ import annotations

import argparse
import getpass
import os
import subprocess
import sys
from pathlib import Path


def resource(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / name


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_ps(script: Path, extra: list[str]) -> int:
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *extra]
    return subprocess.call(cmd)


def main() -> int:
    p = argparse.ArgumentParser(add_help=False, prefix_chars="/-")
    p.add_argument("/host", dest="host")
    p.add_argument("/key", dest="key")
    p.add_argument("/domain", dest="domain", default="UCALL")
    p.add_argument("/port", dest="port", type=int, default=8443)
    p.add_argument("/remover", dest="remove", action="store_true")
    p.add_argument("/?", "/h", action="help")
    args, _ = p.parse_known_args()

    print("UCALL MFA - agente de logon Windows")
    if not is_admin():
        print("ERRO: execute como Administrador (clique com o botão direito > Executar como administrador).")
        return 1

    script = resource("install-ucall-mfa.ps1")
    dll = resource("ucall_mfa_cp.dll")
    if not script.exists() or not dll.exists():
        print("ERRO: pacote incompleto (ficheiros internos em falta).")
        return 1

    if args.remove:
        rc = run_ps(script, ["-Action", "Uninstall"])
    else:
        try:
            host = args.host or input("Servidor MFA (IP ou nome, ex.: 10.15.9.105): ").strip()
            key = args.key or getpass.getpass("Chave do agente (LOGON_AGENT_KEY do servidor): ").strip()
        except EOFError:
            print("ERRO: sem entrada. Use /host e /key na linha de comandos.")
            return 1
        if not host or len(key) < 24:
            print("ERRO: indique o servidor e uma chave com pelo menos 24 caracteres.")
            return 1
        rc = run_ps(script, ["-Action", "Install", "-MfaHost", host, "-AgentKey", key,
                             "-Port", str(args.port), "-Domain", args.domain, "-DllPath", str(dll)])

    if rc == 0:
        print("Concluído. Reinicie o servidor para aplicar.")
    else:
        print(f"ERRO: a instalação terminou com código {rc}.")
    input("Prima Enter para fechar...")
    return rc


if __name__ == "__main__":
    sys.exit(main())
