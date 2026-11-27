# UCALL MFA

Serviço de autenticação de segundo fator para VPNs, firewalls e aplicações, com consola de administração.

## Funcionalidades
- **TOTP** (Google Authenticator, Microsoft Authenticator, etc.): registo por `otpauth://`, ativação com confirmação e códigos de recuperação de uso único.
- **OTP por SMS** através de um gateway configurável: validade de 5 minutos, 5 tentativas, cooldown de 30 s, uso único.
- **RADIUS com Access-Challenge** para FortiGate e outros equipamentos: palavra-passe AD primeiro, código depois.
- **Validação da palavra-passe AD por LDAPS**, com verificação obrigatória do certificado.
- **Gestão de utilizadores e grupos**, API protegida por chave, consola web em `/admin`, relatórios e exportação CSV.
- Códigos de recuperação e OTP SMS guardados apenas como hash SHA-256.

## Instalação

```bash
pip install -r requirements.txt
```

## Configuração

| Variável | Descrição |
|---|---|
| `ADMIN_API_KEY` | Chave da API e da consola. Sem ela, a API responde 503 a tudo |
| `MFA_DB` | Ficheiro SQLite com utilizadores e grupos (default `mfa.db`) |
| `SMS_PROVIDER` | `console` (default, só regista no log) ou `http` |
| `SMS_GATEWAY_URL` | URL do gateway SMS (com `http`) |
| `SMS_GATEWAY_TOKEN` | Token enviado em `Authorization: Bearer ...` |
| `SMS_SENDER_ID` | Remetente, se o gateway o suportar |
| `LDAP_URL` | Ex.: `ldaps://dc01.ucall.co.ao` (substituir pelo controlador de domínio real) |
| `LDAP_USER_DN_TEMPLATE` | `{username}@ucall.co.ao` (UPN do AD) |
| `LDAP_CA_FILE` | Opcional: ficheiro da CA interna, se o certificado do AD não for público |
| `RADIUS_CLIENTS` | Equipamentos autorizados: `ip=segredo,ip2=segredo2` |
| `RADIUS_PORT` | Default 1812 |

Sem `LDAP_URL`, ninguém passa a palavra-passe primária (default seguro). Sem `RADIUS_CLIENTS`, o servidor RADIUS não arranca.

## Consola e API

Com HTTPS (recomendado, ver abaixo):

```powershell
.\start_admin.ps1     # pede a chave em modo oculto e arranca em https://localhost:8443/admin
```

Ou manualmente:

```bash
export ADMIN_API_KEY="chave-longa"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8443 \
  --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
```

Todos os endpoints (exceto `/admin`) exigem o cabeçalho `X-API-Key`.

| Método | Rota | Função |
|---|---|---|
| POST | `/users` | Criar utilizador `{id, username, phone}` |
| GET | `/users` | Listar utilizadores (sem segredos) |
| GET | `/users/{id}` | Consultar um utilizador |
| PATCH | `/users/{id}` | Alterar `username` e/ou `phone` |
| DELETE | `/users/{id}` | Apagar utilizador (204) e retirá-lo dos grupos |
| POST | `/users/{id}/totp/enroll` | Gerar segredo TOTP e URI |
| POST | `/users/{id}/totp/confirm` | Confirmar com código; devolve códigos de recuperação |
| POST | `/users/{id}/totp/verify` | Validar código TOTP |
| POST | `/users/{id}/recovery/verify` | Validar e consumir código de recuperação |
| POST | `/users/{id}/sms/send` | Enviar OTP por SMS |
| POST | `/users/{id}/sms/verify` | Validar OTP por SMS |
| GET / POST | `/groups` | Listar / criar grupo `{name, description}` |
| GET / PATCH / DELETE | `/groups/{id}` | Consultar (com cobertura 2FA), alterar, apagar |
| POST | `/groups/{id}/members` | Adicionar membro `{user_id}` |
| DELETE | `/groups/{id}/members/{user_id}` | Remover membro |
| GET | `/reports/summary` | Totais de 2FA e cobertura por grupo |
| GET | `/reports/users.csv` | Exportar utilizadores em CSV |

## RADIUS para FortiGate

O servidor implementa o fluxo que o FortiGate usa com segundo fator (Access-Challenge):

1. O utilizador introduz a **palavra-passe AD**. O servidor valida-a no LDAPS e responde com um desafio.
2. Se o utilizador tiver TOTP, a resposta pede o código da app. Se só tiver telemóvel, o servidor envia um SMS nesse momento e pede o código recebido.
3. O utilizador introduz o código. Só então há Access-Accept.

Códigos de recuperação também são aceites no passo 3.

**Configuração no FortiGate** (User & Authentication → RADIUS Servers):
- Primary server: IP do servidor onde corre o MFA, porta `1812`.
- Secret: o mesmo valor de `RADIUS_CLIENTS` para o IP do FortiGate.
- Authentication method: **PAP**. O servidor só suporta PAP (User-Password); MS-CHAPv2 não é suportado.
- Teste: criar um utilizador RADIUS no FortiGate e testar a autenticação.

Arranque do servidor RADIUS (porta 1812, sem privilégios especiais no Windows):

```bash
RADIUS_CLIENTS="10.0.0.1=segredo-forte" python -m app.radius
```

**Limitações:** o desafio fica em memória e expira em 120 segundos. Se o servidor reiniciar durante um login, o utilizador tem de começar de novo. Os testes usam um cliente RADIUS simulado; o comportamento com um FortiGate real ainda tem de ser confirmado no equipamento.

## Certificado HTTPS

Um certificado autoassinado para a consola fica em `certs/` (não é versionado):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=UCALL MFA" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:IP_DO_SERVIDOR"
```

Para os browsers aceitarem o certificado sem aviso, importa `certs/cert.pem` como autoridade de confiança nos computadores que usam a consola.

## Testes

```bash
pytest -q
```

## Limitações conhecidas
- Armazenamento em SQLite e um único processo. Cada processo tem a sua cópia em memória.
- A API tem uma única chave de administração, sem utilizadores nem registo de auditoria.
- Sem limite de tentativas de palavra-passe ou de código ainda.
- Segredos TOTP guardados em claro na base de dados.
- O formato do pedido ao gateway SMS é genérico (JSON com Bearer token) e tem de ser confirmado com a documentação do GetaWay.
- Ainda não testado contra o AD real nem contra um FortiGate real.
