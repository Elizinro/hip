#!/usr/bin/env bash
set -Eeuo pipefail

# ------------------------------------------------------------
# hip.sh - OSINT passivo para domínio/host
# Coleta DNS/WHOIS/RDAP, HTTP/TLS, traceroute, crt.sh e evidências.
# Saída: out/<domain>/<timestamp>/
# Opcional: --read -> roda summarize_run.py no fim (imprime no stdout)
# ------------------------------------------------------------

DOMAIN=""
INVITE_ID=""         # ex.: 685940114 (opcional)
CNPJ=""              # ex.: 57.634.997/0001-59 (opcional)
PHONE_RAW=""         # ex.: 13378262523 (opcional)
OUT_ROOT="$(pwd)/out"
INSTALL_DEPS=0
SKIP_MTR=0
AUTO_READ="${HIP_READ:-0}"        # 1 = roda summarize no final
DNS_TYPES="A,AAAA,NS,MX,TXT,SOA"  # personalizável: -t "A,NS,SOA" etc.

# ---- util: caminho da própria script (ROOT)
SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
done
ROOT="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"

usage() {
  cat <<EOF
Uso: $0 [dominio-ou-URL] [opções]

Você pode passar o domínio como primeiro argumento POSICIONAL (ex.: $0 agendagabana.com.br)
ou usar -d/--domain.

Obrigatórios:
  -d, --domain <dominio>       Domínio/host (ex.: bomboneria777.com)
                               (alternativa: passe como 1º argumento posicional)

Opcionais:
  -t, --types "A,AAAA,NS,MX,TXT,SOA"   Tipos DNS a consultar (default: ${DNS_TYPES})
  -i, --invite-id <id>         Valor de ?id=... p/ capturar página (ex.: 685940114)
  -c, --cnpj <cnpj>            CNPJ p/ validação (ex.: 57.634.997/0001-59)
  -p, --phone <numero>         Telefone cru p/ normalização (ex.: 13378262523)
  -o, --outdir <pasta>         Raiz da saída (default: ${OUT_ROOT})
  --install-deps               Instala dependências (apt + venv + pip)
  --skip-mtr                   Não roda mtr
  --read                       Ao final, sumariza (usa summarize_run.py) e imprime
  -h, --help                   Esta ajuda

Exemplos:
  $0 agendagabana.com.br
  $0 -d bomboneria777.com
  $0 -t "A,NS,SOA" agendagabana.com.br
  $0 --read agendagabana.com.br
  HIP_READ=1 $0 -d bomboneria777.com
EOF
}

log() { echo "[$(date -u +%H:%M:%S)] $*"; }
savecmd() { # $1=descrição $2=arquivo $3..=comando
  local desc="$1"; shift
  local file="$1"; shift
  log "${desc} -> ${file}"
  { "$@" ; } > "${file}" 2>&1 || true
}

# ---- parse args (aceita posicional p/ DOMAIN)
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain) DOMAIN="$2"; shift 2;;
    -t|--types) DNS_TYPES="$2"; shift 2;;
    -i|--invite-id) INVITE_ID="$2"; shift 2;;
    -c|--cnpj) CNPJ="$2"; shift 2;;
    -p|--phone) PHONE_RAW="$2"; shift 2;;
    -o|--outdir) OUT_ROOT="$2"; shift 2;;
    --install-deps) INSTALL_DEPS=1; shift;;
    --skip-mtr) SKIP_MTR=1; shift;;
    --read) AUTO_READ=1; shift;;
    -h|--help) usage; exit 0;;
    --) shift; break;;
    -*)
      echo "Arg desconhecido: $1"
      usage; exit 1;;
    *)
      POSITIONAL+=("$1"); shift;;
  esac
done

# Se DOMAIN não veio por flag, use o primeiro posicional
if [[ -z "${DOMAIN}" && ${#POSITIONAL[@]} -gt 0 ]]; then
  DOMAIN="${POSITIONAL[0]}"
fi

# Normaliza URL -> host (remove esquema, caminho, porta, trailing dot)
if [[ -n "${DOMAIN}" ]]; then
  DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"
  DOMAIN="${DOMAIN%%/*}"; DOMAIN="${DOMAIN%%:*}"; DOMAIN="${DOMAIN%.}"
fi

if [[ -z "${DOMAIN}" ]]; then
  echo "Erro: domínio é obrigatório (como posicional ou com -d)."
  usage; exit 1
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_ROOT}/${DOMAIN}/${TS}"
mkdir -p "${OUT_DIR}"
echo "${DOMAIN}" > "${OUT_DIR}/domain.txt"

# ---- dependências
ensure_cmd() { command -v "$1" >/dev/null 2>&1; }
apt_install() { DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"; }

if [[ "${INSTALL_DEPS}" -eq 1 ]]; then
  log "Instalando dependências via apt (pode demorar)..."
  apt-get update -y
  apt_install dnsutils whois curl openssl jq traceroute mtr-tiny python3 python3-venv python3-pip ca-certificates
  log "Criando venv Python..."
  python3 -m venv "${OUT_ROOT}/.venv"
  # shellcheck disable=SC1091
  source "${OUT_ROOT}/.venv/bin/activate"
  pip install --upgrade pip >/dev/null
  if [[ -f "$(pwd)/requirements.txt" ]]; then
    pip install -r "$(pwd)/requirements.txt"
  else
    log "requirements.txt ausente; pulando pip install"
  fi
else
  # Se já existir venv, use
  if [[ -f "${OUT_ROOT}/.venv/bin/activate" ]]; then
    # shellcheck disable=SC1091
    source "${OUT_ROOT}/.venv/bin/activate"
  fi
fi

# Checagem mínima (falhar se faltar algo crítico)
MISSING=0
for c in dig host whois curl openssl jq; do
  if ! ensure_cmd "$c"; then
    echo "Falta comando: $c (use --install-deps)"
    MISSING=1
  fi
done
[[ $MISSING -eq 0 ]] || { echo "Instale as dependências e rode novamente."; exit 1; }

TRCMD=""
if ensure_cmd traceroute; then TRCMD="traceroute"; elif ensure_cmd tracepath; then TRCMD="tracepath"; fi

log "Domínio/host: ${DOMAIN}"

# ---- DNS (lista de tipos configurável)
DNS_TYPES_NORM="$(echo "$DNS_TYPES" | tr '[:lower:],;/' '[:upper:]   ' | xargs)"
for RT in $DNS_TYPES_NORM; do
  case "$RT" in
    A|AAAA|NS|MX|TXT)
      savecmd "DNS ${RT}" "${OUT_DIR}/dns_${RT}.txt" dig +short "${RT}" "${DOMAIN}";;
    SOA)
      savecmd "DNS ${RT}" "${OUT_DIR}/dns_${RT}.txt" dig "${RT}" "${DOMAIN}";;
    ANY)
      savecmd "DNS ANY" "${OUT_DIR}/dns_ANY.txt" dig ANY "${DOMAIN}";;
    *)
      log "Tipo DNS desconhecido/ignorado: ${RT}";;
  esac
done

# trace de delegação
savecmd "dig +trace"     "${OUT_DIR}/dns_trace.txt"       dig +trace "${DOMAIN}"

# host atalhos
savecmd "host geral"     "${OUT_DIR}/host_all.txt"        bash -c "host '${DOMAIN}'; host -t ns '${DOMAIN}'; host -t mx '${DOMAIN}'; host -t txt '${DOMAIN}'"

# ---- WHOIS/RDAP
savecmd "WHOIS domínio (completo)" "${OUT_DIR}/whois_domain_full.txt" whois "${DOMAIN}"
savecmd "WHOIS domínio (filtrado)" "${OUT_DIR}/whois_domain_grep.txt" bash -c "whois '${DOMAIN}' | grep -Ei 'Registrar|Creation Date|Updated Date|Expiry|Status|Name Server|Registrant|Admin|Tech'"

# RDAP genérico (IANA)
savecmd "RDAP domínio"   "${OUT_DIR}/rdap_domain.json"    bash -c "curl -s 'https://rdap.bootstrap.iana.org/domain/${DOMAIN}' || true"

# ---- IPs/ASN
A_IPS="$(dig +short A "${DOMAIN}" | sort -u || true)"
AAAA_IPS="$(dig +short AAAA "${DOMAIN}" | sort -u || true)"
echo "${A_IPS}"    > "${OUT_DIR}/ips_ipv4.txt"
echo "${AAAA_IPS}" > "${OUT_DIR}/ips_ipv6.txt"

if [[ -s "${OUT_DIR}/ips_ipv4.txt" ]]; then
  while read -r ip; do
    [[ -z "$ip" ]] && continue
    savecmd "WHOIS IP ${ip}" "${OUT_DIR}/whois_ip_${ip}.txt" bash -c "whois '${ip}' | grep -Ei 'origin|OriginAS|route|netname|descr|OrgName|country|owner|mnt-by|CustName|Organization'"
  done < "${OUT_DIR}/ips_ipv4.txt"
fi

# ---- HTTP/S
savecmd "curl -I -L"     "${OUT_DIR}/http_head.txt"       bash -c "curl -I -L 'https://${DOMAIN}'"
savecmd "curl -v"        "${OUT_DIR}/http_verbose.txt"    bash -c "curl -v 'https://${DOMAIN}/' -o /dev/null"
savecmd "curl timing"    "${OUT_DIR}/http_timing.txt"     bash -c "curl -sSL -D - -o /dev/null 'https://${DOMAIN}' -w '\nCODE:%{http_code} REDIR:%{redirect_url} TIME_TOTAL:%{time_total}s\n'"

# TLS cert (SNI)
savecmd "openssl cert"   "${OUT_DIR}/tls_cert.txt"        bash -c "echo | openssl s_client -connect '${DOMAIN}:443' -servername '${DOMAIN}' -showcerts 2>/dev/null | openssl x509 -noout -issuer -subject -dates -ext subjectAltName"

# ---- Traceroute / mtr
if [[ -n "${TRCMD}" ]]; then
  savecmd "${TRCMD}"     "${OUT_DIR}/traceroute.txt"      "${TRCMD}" "${DOMAIN}"
fi
if [[ "${SKIP_MTR}" -eq 0 ]] && ensure_cmd mtr; then
  MTR_FLAGS="-rwc 100"
  mtr --help 2>&1 | grep -q -- " -z" && MTR_FLAGS="-rwzc 100"
  savecmd "mtr 100p"     "${OUT_DIR}/mtr_report.txt"      bash -c "mtr ${MTR_FLAGS} '${DOMAIN}'"
fi

# ---- E-mail (MX/SPF/DMARC)
savecmd "MX/TXT/DMARC"   "${OUT_DIR}/email_dns.txt"       bash -c "echo '== MX =='; dig MX '${DOMAIN}' +short; echo; echo '== TXT =='; dig TXT '${DOMAIN}' +short; echo; echo '== _dmarc =='; dig TXT _dmarc.'${DOMAIN}' +short;"

# ---- crt.sh (CT logs) com fallback + UA + tolerância
CRT1=$(mktemp)
CRT2=$(mktemp)
curl -s --compressed -H 'User-Agent: hip/1.0' "https://crt.sh/?q=%25${DOMAIN}&output=json" > "$CRT1" || true
if grep -q "BEGIN_HEADERS\|Unsupported use of" "$CRT1"; then
  curl -s --compressed -H 'User-Agent: hip/1.0' "https://crt.sh/?q=${DOMAIN}&output=json" > "$CRT2" || true
  cp "$CRT2" "$CRT1"
fi
cp "$CRT1" "${OUT_DIR}/crtsh.json"
jq -r '.[].name_value?' "${OUT_DIR}/crtsh.json" 2>/dev/null | sort -u > "${OUT_DIR}/crtsh_names.txt" || true
rm -f "$CRT1" "$CRT2"

# ---- Evidências (HTML + headers) seguindo redirects
savecmd "html raiz (headers+body)" "${OUT_DIR}/evidence_headers_root.txt" bash -c "curl -sSL --compressed -D - -o '${OUT_DIR}/page_root.html' 'https://${DOMAIN}/'"
if [[ -n "${INVITE_ID}" ]]; then
  savecmd "html id=${INVITE_ID} (headers+body)" "${OUT_DIR}/evidence_headers_id.txt" bash -c "curl -sSL --compressed -D - -o '${OUT_DIR}/page_id_${INVITE_ID}.html' 'https://${DOMAIN}/?id=${INVITE_ID}'"
fi

# ---- Python helpers (opcionais)
PY_EXE="python3"
if [[ -n "${VIRTUAL_ENV:-}" ]]; then PY_EXE="python"; fi
if command -v "${PY_EXE}" >/dev/null 2>&1; then
  if [[ -f "python/osint_quick.py" ]]; then
    log "Rodando python/osint_quick.py..."
    "${PY_EXE}" python/osint_quick.py "${DOMAIN}" | tee "${OUT_DIR}/osint_quick_output.json" >/dev/null || true
  fi
  if [[ -n "${CNPJ}" && -f "python/cnpj_check.py" ]]; then
    log "Validação CNPJ..."
    "${PY_EXE}" python/cnpj_check.py "${CNPJ}" | tee "${OUT_DIR}/cnpj_check.txt" >/dev/null || true
  fi
  if [[ -n "${PHONE_RAW}" && -f "python/phone_parse.py" ]]; then
    log "Normalização telefone..."
    "${PY_EXE}" python/phone_parse.py "${PHONE_RAW}" | tee "${OUT_DIR}/phone_parse.txt" >/dev/null || true
  fi
fi

# ---- Resumo rápido (arquivo simples)
{
  echo "# Resumo - ${DOMAIN} @ ${TS}"
  echo
  echo "A IPs:"
  sed 's/^/  /' "${OUT_DIR}/ips_ipv4.txt" 2>/dev/null || true
  echo
  echo "NS:"
  sed 's/^/  /' "${OUT_DIR}/dns_NS.txt" 2>/dev/null || true
  echo
  echo "MX:"
  sed 's/^/  /' "${OUT_DIR}/dns_MX.txt" 2>/dev/null || true
  echo
  echo "HTTP timing:"
  sed 's/^/  /' "${OUT_DIR}/http_timing.txt" 2>/dev/null || true
  echo
  echo "TLS (issuer/subject/dates):"
  sed 's/^/  /' "${OUT_DIR}/tls_cert.txt" 2>/dev/null | head -n 20 || true
  echo
  if [[ -n "${INVITE_ID}" ]]; then
    echo "Evidências salvas: page_root.html, page_id_${INVITE_ID}.html"
  else
    echo "Evidências salvas: page_root.html"
  fi
} > "${OUT_DIR}/SUMMARY.txt"

log "Concluído. Saída em: ${OUT_DIR}"

# ---- Pós: auto-read (sumariza e imprime) -------------------
if [[ "${AUTO_READ}" -eq 1 ]]; then
  # Escolhe Python: venv de out/ > venv raiz > python3 > python
  if [[ -x "${OUT_ROOT}/.venv/bin/python" ]]; then
    PY="${OUT_ROOT}/.venv/bin/python"
  elif [[ -x "${ROOT}/.venv/bin/python" ]]; then
    PY="${ROOT}/.venv/bin/python"
  elif command -v python3 >/dev/null 2>&1; then
    PY="python3"
  elif command -v python >/dev/null 2>&1; then
    PY="python"
  else
    log "Resumo não gerado (Python ausente)."
    exit 0
  fi

  # Localiza summarize_run.py
  if [[ -f "${ROOT}/summarize_run.py" ]]; then
    SUM="${ROOT}/summarize_run.py"
  elif [[ -f "${ROOT}/python/summarize_run.py" ]]; then
    SUM="${ROOT}/python/summarize_run.py"
  else
    log "Resumo não gerado (summarize_run.py não encontrado em raiz nem em python/)."
    exit 0
  fi

  # Garante flush de disco e roda
  sync || true
  log "Gerando relatório com summarize_run.py..."
  set +e
  "${PY}" "${SUM}" "${OUT_DIR}" --stdout
  RC=$?
  set -e
  if [[ $RC -ne 0 ]]; then
    log "Falha ao gerar relatório (rc=${RC}). Veja arquivos em: ${OUT_DIR}"
  fi
fi