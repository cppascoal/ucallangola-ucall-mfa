// UCALL MFA — Credential Provider para logon do Windows (Windows Server / cliente).
//
// Fluxo (três passos no servidor, uma credencial no ecrã):
//   1. Utilizador, palavra-passe AD e método (aplicação, SMS ou pergunta) -> "Entrar"
//      POST /agent/logon/start      -> valida a palavra-passe e devolve uma sessão
//      POST /agent/logon/challenge  -> envia o SMS ou devolve a pergunta de segurança
//   2. O ecrã mostra a instrução (código ou pergunta) no campo de estado; o utilizador
//      escreve o código/resposta e carrega em "Entrar"
//      POST /agent/logon/verify     -> valida; se aprovar, entrega as credenciais ao Windows
//
// Configuração (HKLM\SOFTWARE\UCALL\MFA, criada na instalação):
//   Host       REG_SZ    IP ou nome do servidor MFA (ex.: 10.15.9.105)
//   Port       REG_DWORD porta HTTPS (default 8443)
//   AgentKey   REG_SZ    chave de agente (LOGON_AGENT_KEY no servidor)
//   Domain     REG_SZ    domínio AD (default UCALL)
//   FailOpen   REG_DWORD 0 = bloqueia se o servidor MFA estiver inacessível (default)
//                        1 = permite logon só com a palavra-passe (NÃO usar em produção)

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <credentialprovider.h>
#include <wincred.h>
#include <ntsecapi.h>
#include <winhttp.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

// GUID do provider (não mudar depois de instalado)
static const CLSID CLSID_UcallMfaProvider =
    { 0x6f1d2c3a, 0x4b5e, 0x4a9d, { 0x8c, 0x7e, 0x2b, 0x1a, 0x90, 0x44, 0x55, 0x66 } };

static LONG g_dllRefs = 0;
static HINSTANCE g_hInst = nullptr;

enum FieldId { FID_TITLE = 0, FID_USER, FID_PASS, FID_METHOD, FID_CODE, FID_SUBMIT, FID_COUNT };

// métodos na mesma ordem do combo; os identificadores são os do servidor
static const wchar_t* const kMethodLabels[] = {
    L"Aplicação de autenticação", L"SMS", L"Pergunta de segurança"
};
static const char* const kMethodIds[] = { "totp", "sms", "question" };
static const DWORD kMethodCount = 3;

// ---------- utilitários ----------
static std::wstring ReadRegString(LPCWSTR name) {
    HKEY k; std::wstring out;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\UCALL\\MFA", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t buf[512]; DWORD cb = sizeof(buf), type = 0;
        if (RegQueryValueExW(k, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS && type == REG_SZ) {
            out.assign(buf);
        }
        RegCloseKey(k);
    }
    return out;
}

static DWORD ReadRegDword(LPCWSTR name, DWORD def) {
    HKEY k; DWORD v = def;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\UCALL\\MFA", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        DWORD cb = sizeof(v), type = 0;
        RegQueryValueExW(k, name, nullptr, &type, reinterpret_cast<LPBYTE>(&v), &cb);
        RegCloseKey(k);
    }
    return v;
}

// JSON mínimo e seguro para os valores enviados
static std::string JsonEscape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; StringCchPrintfA(b, 8, "\\u%04x", c); out += b; }
                else out += static_cast<char>(c);
        }
    }
    return out;
}

static std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring FromUtf8(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

// Lê uma string JSON a partir de pos (aponta para a aspa de abertura) e avança pos.
static std::string ReadJsonString(const std::string& j, size_t& pos) {
    std::string out;
    if (pos >= j.size() || j[pos] != '"') return out;
    ++pos;
    while (pos < j.size()) {
        char c = j[pos];
        if (c == '"') { ++pos; break; }
        if (c != '\\' || pos + 1 >= j.size()) { out += c; ++pos; continue; }
        char n = j[pos + 1];
        pos += 2;
        switch (n) {
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'u': {
                if (pos + 4 > j.size()) return out;
                unsigned long cp = strtoul(j.substr(pos, 4).c_str(), nullptr, 16);
                pos += 4;
                if (cp < 0x80) out += static_cast<char>(cp);
                else if (cp < 0x800) {
                    out += static_cast<char>(0xC0 | (cp >> 6));
                    out += static_cast<char>(0x80 | (cp & 0x3F));
                } else {
                    out += static_cast<char>(0xE0 | (cp >> 12));
                    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                    out += static_cast<char>(0x80 | (cp & 0x3F));
                }
                break;
            }
            default: out += n; break;
        }
    }
    return out;
}

static std::string JsonGetString(const std::string& j, const std::string& key) {
    size_t p = j.find("\"" + key + "\"");
    if (p == std::string::npos) return std::string();
    p = j.find(':', p);
    if (p == std::string::npos) return std::string();
    ++p;
    while (p < j.size() && (j[p] == ' ' || j[p] == '\t')) ++p;
    return ReadJsonString(j, p);
}

static std::vector<std::string> JsonGetStrings(const std::string& j, const std::string& key) {
    std::vector<std::string> out;
    size_t p = j.find("\"" + key + "\"");
    if (p == std::string::npos) return out;
    p = j.find('[', p);
    if (p == std::string::npos) return out;
    ++p;
    while (p < j.size()) {
        while (p < j.size() && (j[p] == ' ' || j[p] == ',' || j[p] == '\t' || j[p] == '\r' || j[p] == '\n')) ++p;
        if (p >= j.size() || j[p] != '"') break;
        out.push_back(ReadJsonString(j, p));
    }
    return out;
}

// Chama um endpoint do servidor MFA.
// Devolve 0 = OK (200), 1 = recusado pelo servidor (4xx), 2 = servidor inacessível ou erro.
static int PostAgent(LPCWSTR path, const std::string& body, std::string& response, std::wstring& message) {
    std::wstring host = ReadRegString(L"Host");
    DWORD port = ReadRegDword(L"Port", 8443);
    std::wstring key = ReadRegString(L"AgentKey");
    if (host.empty() || key.empty()) { message = L"MFA não configurado neste servidor."; return 2; }

    std::wstring headers = L"Content-Type: application/json\r\nX-Agent-Key: " + key + L"\r\n";

    int result = 2;
    HINTERNET hs = WinHttpOpen(L"UCALL-MFA-CP/1.1", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!hs) { message = L"Falha interna do agente MFA."; return 2; }
    WinHttpSetTimeouts(hs, 5000, 5000, 5000, 5000);

    HINTERNET hc = WinHttpConnect(hs, host.c_str(), (INTERNET_PORT)port, 0);
    HINTERNET hr = hc ? WinHttpOpenRequest(hc, L"POST", path, nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
    if (hr &&
        WinHttpSendRequest(hr, headers.c_str(), (DWORD)-1L, (LPVOID)body.data(), (DWORD)body.size(),
                           (DWORD)body.size(), 0) &&
        WinHttpReceiveResponse(hr, nullptr)) {
        DWORD status = 0, sz = sizeof(status);
        WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hr, &avail) && avail > 0) {
            std::string chunk(avail, '\0');
            DWORD got = 0;
            if (!WinHttpReadData(hr, &chunk[0], avail, &got) || got == 0) break;
            response.append(chunk.data(), got);
        }
        if (status == 200) {
            result = 0;
        } else {
            std::string detail = JsonGetString(response, "detail");
            message = detail.empty()
                ? L"Servidor MFA devolveu erro " + std::to_wstring(status) + L"."
                : FromUtf8(detail);
            result = (status >= 400 && status < 500) ? 1 : 2;
        }
    } else {
        message = L"Servidor MFA inacessível. Contacte o administrador.";
    }

    if (hr) WinHttpCloseHandle(hr);
    if (hc) WinHttpCloseHandle(hc);
    WinHttpCloseHandle(hs);
    return result;
}

// ---------- credencial ----------
class CCredential : public ICredentialProviderCredential {
public:
    CCredential() : _ref(1), _events(nullptr), _eventsCtx(0), _methodIndex(0), _stage(0) {}

    // IUnknown
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) {
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential) {
            *ppv = static_cast<ICredentialProviderCredential*>(this); AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_ref); }
    STDMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&_ref);
        if (r == 0) delete this;
        return r;
    }

    // ICredentialProviderCredential
    STDMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) {
        if (_events) _events->Release();
        _events = pcpce; if (_events) _events->AddRef();
        return S_OK;
    }
    STDMETHODIMP UnAdvise() {
        if (_events) { _events->Release(); _events = nullptr; }
        return S_OK;
    }
    STDMETHODIMP SetSelected(BOOL* pbAutoLogon) { *pbAutoLogon = FALSE; return S_OK; }
    STDMETHODIMP SetDeselected() { Reset(); return S_OK; }

    STDMETHODIMP GetFieldState(DWORD fid, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                               CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) {
        if (fid >= FID_COUNT) return E_INVALIDARG;
        *pcpfis = CPFIS_NONE;
        *pcpfs = (fid == FID_TITLE) ? CPFS_DISPLAY_IN_BOTH : CPFS_DISPLAY_IN_SELECTED_TILE;
        return S_OK;
    }

    STDMETHODIMP GetStringValue(DWORD fid, PWSTR* ppwsz) {
        const wchar_t* text = nullptr;
        switch (fid) {
            case FID_TITLE: text = L"Autenticação UCALL MFA"; break;
            case FID_USER:  text = L"Utilizador"; break;
            case FID_PASS:  text = L"Palavra-passe"; break;
            case FID_METHOD: text = L"Método de verificação"; break;
            case FID_CODE:  text = L"Código ou resposta"; break;
            default: return E_INVALIDARG;
        }
        return SHStrDupW(text, ppwsz);
    }

    STDMETHODIMP GetBitmapValue(DWORD, HBITMAP* phbmp) { *phbmp = nullptr; return E_NOTIMPL; }
    STDMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) { return E_NOTIMPL; }
    STDMETHODIMP GetSubmitButtonValue(DWORD fid, DWORD* pdwAdjacentTo) {
        if (fid != FID_SUBMIT) return E_INVALIDARG;
        *pdwAdjacentTo = FID_CODE;
        return S_OK;
    }
    STDMETHODIMP GetComboBoxValueCount(DWORD fid, DWORD* pcItems, DWORD* pdwSelectedItem) {
        if (fid != FID_METHOD) return E_INVALIDARG;
        *pcItems = kMethodCount;
        *pdwSelectedItem = _methodIndex;
        return S_OK;
    }
    STDMETHODIMP GetComboBoxValueAt(DWORD fid, DWORD item, PWSTR* ppwsz) {
        if (fid != FID_METHOD || item >= kMethodCount) return E_INVALIDARG;
        return SHStrDupW(kMethodLabels[item], ppwsz);
    }
    STDMETHODIMP SetStringValue(DWORD fid, PCWSTR pwz) {
        if (fid == FID_USER) _user = pwz;
        else if (fid == FID_PASS) _pass = pwz;
        else if (fid == FID_CODE) _code = pwz;
        else return E_INVALIDARG;
        return S_OK;
    }
    STDMETHODIMP SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
    STDMETHODIMP SetComboBoxSelectedValue(DWORD fid, DWORD item) {
        if (fid != FID_METHOD || item >= kMethodCount) return E_INVALIDARG;
        _methodIndex = item;
        return S_OK;
    }
    STDMETHODIMP CommandLinkClicked(DWORD) { return E_NOTIMPL; }

    STDMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                  CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                  PWSTR* ppwszOptionalStatusText,
                                  CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        *ppwszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;

        if (_stage == 0) {
            if (_user.empty() || _pass.empty()) {
                return Show(L"Preencha utilizador e palavra-passe.", CPSI_ERROR, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
            }
            // guarda a identidade validada: o passo 3 usa estes valores, não o que estiver no ecrã
            _authUser = _user;
            _authPass = _pass;
            std::string resp;
            std::wstring msg;
            std::string body = "{\"username\":\"" + JsonEscape(ToUtf8(_authUser)) +
                               "\",\"password\":\"" + JsonEscape(ToUtf8(_authPass)) + "\"}";
            int r = PostAgent(L"/agent/logon/start", body, resp, msg);
            SecureZeroMemory(&body[0], body.size());
            if (r == 2 && ReadRegDword(L"FailOpen", 0) == 1) return Finish(pcpgsr, pcpcs, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
            if (r != 0) return Fail(msg, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);

            std::string wanted = kMethodIds[_methodIndex];
            std::vector<std::string> methods = JsonGetStrings(resp, "methods");
            if (std::find(methods.begin(), methods.end(), wanted) == methods.end()) {
                return Fail(L"Este método não está ativo para o seu utilizador.", ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
            }
            _session = JsonGetString(resp, "session");

            resp.clear();
            body = "{\"session\":\"" + JsonEscape(_session) + "\",\"method\":\"" + wanted + "\"}";
            r = PostAgent(L"/agent/logon/challenge", body, resp, msg);
            if (r != 0) return Fail(msg, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);

            _authMethod = wanted;
            _stage = 1;
            _pass.clear();
            std::wstring prompt = FromUtf8(JsonGetString(resp, "prompt"));
            if (prompt.empty()) prompt = L"Introduza o código ou a resposta.";
            return Show(prompt, CPSI_NONE, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
        }

        // passo 3: código ou resposta
        if (_code.empty()) {
            return Show(L"Introduza o código ou a resposta.", CPSI_ERROR, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
        }
        std::string resp;
        std::wstring msg;
        std::string body = "{\"session\":\"" + JsonEscape(_session) + "\",\"method\":\"" + _authMethod +
                           "\",\"code\":\"" + JsonEscape(ToUtf8(_code)) + "\"}";
        SecureZeroMemory(&_code[0], _code.size() * sizeof(wchar_t));
        _code.clear();
        int r = PostAgent(L"/agent/logon/verify", body, resp, msg);
        SecureZeroMemory(&body[0], body.size());
        if (r == 2 && ReadRegDword(L"FailOpen", 0) == 1) return Finish(pcpgsr, pcpcs, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
        if (r != 0) return Fail(msg, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
        return Finish(pcpgsr, pcpcs, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
    }

    STDMETHODIMP ReportResult(NTSTATUS, NTSTATUS, PWSTR* ppwszOptionalStatusText,
                              CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) {
        *ppwszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;
        return S_OK;
    }

private:
    HRESULT Show(const std::wstring& text, CREDENTIAL_PROVIDER_STATUS_ICON icon,
                 PWSTR* ppwsz, CREDENTIAL_PROVIDER_STATUS_ICON* picon) {
        *picon = icon;
        return SHStrDupW(text.c_str(), ppwsz);
    }

    // erro: volta ao passo 1 (a sessão do servidor é de uso único)
    HRESULT Fail(const std::wstring& text, PWSTR* ppwsz, CREDENTIAL_PROVIDER_STATUS_ICON* picon) {
        Reset();
        return Show(text, CPSI_ERROR, ppwsz, picon);
    }

    // aprovado: entrega as credenciais ao Windows para o logon normal
    HRESULT Finish(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                   CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                   PWSTR* ppwsz, CREDENTIAL_PROVIDER_STATUS_ICON* picon) {
        std::wstring qualified = ReadRegString(L"Domain");
        if (qualified.empty()) qualified = L"UCALL";
        qualified += L"\\" + _authUser;

        DWORD cb = 0;
        CredPackAuthenticationBufferW(0, const_cast<LPWSTR>(qualified.c_str()),
                                      const_cast<LPWSTR>(_authPass.c_str()), nullptr, &cb);
        BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(cb));
        if (!buf || !CredPackAuthenticationBufferW(0, const_cast<LPWSTR>(qualified.c_str()),
                                                   const_cast<LPWSTR>(_authPass.c_str()), buf, &cb)) {
            if (buf) CoTaskMemFree(buf);
            return Fail(L"Falha ao preparar as credenciais.", ppwsz, picon);
        }

        ULONG pkg = 0;
        HANDLE lsa = nullptr;
        if (LsaConnectUntrusted(&lsa) == 0) {
            LSA_STRING name;
            name.Buffer = const_cast<PCHAR>("Negotiate");
            name.Length = (USHORT)strlen("Negotiate");
            name.MaximumLength = name.Length + 1;
            LsaLookupAuthenticationPackage(lsa, &name, &pkg);
            LsaDeregisterLogonProcess(lsa);
        }

        pcpcs->clsidCredentialProvider = CLSID_UcallMfaProvider;
        pcpcs->rgbSerialization = buf;
        pcpcs->cbSerialization = cb;
        pcpcs->ulAuthenticationPackage = pkg;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;

        Reset();
        return S_OK;
    }

    // apaga segredos da memória e volta ao passo 1
    void Reset() {
        if (!_pass.empty()) SecureZeroMemory(&_pass[0], _pass.size() * sizeof(wchar_t));
        if (!_code.empty()) SecureZeroMemory(&_code[0], _code.size() * sizeof(wchar_t));
        if (!_authPass.empty()) SecureZeroMemory(&_authPass[0], _authPass.size() * sizeof(wchar_t));
        _pass.clear();
        _code.clear();
        _authPass.clear();
        _authUser.clear();
        _session.clear();
        _authMethod.clear();
        _stage = 0;
    }

    LONG _ref;
    ICredentialProviderCredentialEvents* _events;
    UINT_PTR _eventsCtx;
    DWORD _methodIndex;
    int _stage;                 // 0 = palavra-passe e método; 1 = aguarda código/resposta
    std::wstring _user, _pass, _code;
    std::wstring _authUser, _authPass;
    std::string _session, _authMethod;
};

// ---------- provider ----------
class CProvider : public ICredentialProvider {
public:
    CProvider() : _ref(1), _cred(nullptr) {}

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) {
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
            *ppv = static_cast<ICredentialProvider*>(this); AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_ref); }
    STDMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&_ref);
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) {
        // apenas logon e desbloqueio; CredUI e mudança de palavra-passe não são tratados
        if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
        _scenario = cpus;
        return S_OK;
    }
    STDMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) { return E_NOTIMPL; }
    STDMETHODIMP Advise(ICredentialProviderEvents*, UINT_PTR) { return S_OK; }
    STDMETHODIMP UnAdvise() { return S_OK; }

    STDMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) { *pdwCount = FID_COUNT; return S_OK; }

    STDMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) {
        static const struct { CREDENTIAL_PROVIDER_FIELD_TYPE type; LPCWSTR label; } spec[FID_COUNT] = {
            { CPFT_LARGE_TEXT, L"Autenticação UCALL MFA" },
            { CPFT_EDIT_TEXT, L"Utilizador" },
            { CPFT_PASSWORD_TEXT, L"Palavra-passe" },
            { CPFT_COMBOBOX, L"Método de verificação" },
            { CPFT_EDIT_TEXT, L"Código ou resposta" },
            { CPFT_SUBMIT_BUTTON, L"Entrar" },
        };
        if (dwIndex >= FID_COUNT) return E_INVALIDARG;
        auto* d = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!d) return E_OUTOFMEMORY;
        d->dwFieldID = dwIndex;
        d->cpft = spec[dwIndex].type;
        d->guidFieldType = GUID_NULL;
        SHStrDupW(spec[dwIndex].label, &d->pszLabel);
        *ppcpfd = d;
        return S_OK;
    }

    STDMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) {
        *pdwCount = 1; *pdwDefault = 0; *pbAutoLogonWithDefault = FALSE;
        return S_OK;
    }

    STDMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) {
        if (dwIndex != 0) return E_INVALIDARG;
        *ppcpc = new (std::nothrow) CCredential();
        return *ppcpc ? S_OK : E_OUTOFMEMORY;
    }

private:
    LONG _ref;
    CCredential* _cred;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _scenario = CPUS_INVALID;
};

// ---------- fábrica COM ----------
class CFactory : public IClassFactory {
public:
    CFactory() : _ref(1) {}
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) {
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this); AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_ref); }
    STDMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&_ref);
        if (r == 0) delete this;
        return r;
    }
    STDMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) {
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) CProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    STDMETHODIMP LockServer(BOOL lock) {
        if (lock) InterlockedIncrement(&g_dllRefs); else InterlockedDecrement(&g_dllRefs);
        return S_OK;
    }
private:
    LONG _ref;
};

// ---------- exportações da DLL ----------
BOOL APIENTRY DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) { g_hInst = hinst; DisableThreadLibraryCalls(hinst); }
    return TRUE;
}

STDAPI DllCanUnloadNow() { return g_dllRefs == 0 ? S_OK : S_FALSE; }

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (rclsid != CLSID_UcallMfaProvider) return CLASS_E_CLASSNOTAVAILABLE;
    auto* f = new (std::nothrow) CFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

static HRESULT SetRegString(HKEY root, LPCWSTR path, LPCWSTR name, LPCWSTR value) {
    HKEY k;
    if (RegCreateKeyExW(root, path, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return E_FAIL;
    LONG r = RegSetValueExW(k, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value),
                            (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return r == ERROR_SUCCESS ? S_OK : E_FAIL;
}

STDAPI DllRegisterServer() {
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(g_hInst, path, MAX_PATH);
    LPCWSTR clsid = L"{6F1D2C3A-4B5E-4A9D-8C7E-2B1A90445566}";
    std::wstring base = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + clsid;
    HRESULT hr = SetRegString(HKEY_LOCAL_MACHINE, base.c_str(), nullptr, L"UCALL MFA Credential Provider");
    if (FAILED(hr)) return hr;
    hr = SetRegString(HKEY_LOCAL_MACHINE, (base + L"\\InprocServer32").c_str(), nullptr, path);
    if (FAILED(hr)) return hr;
    hr = SetRegString(HKEY_LOCAL_MACHINE, (base + L"\\InprocServer32").c_str(), L"ThreadingModel", L"Apartment");
    if (FAILED(hr)) return hr;
    std::wstring cp = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + clsid;
    return SetRegString(HKEY_LOCAL_MACHINE, cp.c_str(), nullptr, L"UCALL MFA");
}

STDAPI DllUnregisterServer() {
    LPCWSTR clsid = L"{6F1D2C3A-4B5E-4A9D-8C7E-2B1A90445566}";
    std::wstring cp = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + clsid;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, cp.c_str());
    std::wstring base = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + clsid;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, base.c_str());
    return S_OK;
}
