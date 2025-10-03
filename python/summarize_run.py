#!/usr/bin/env python3
import sys, json, re, argparse
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Tuple
from urllib.parse import urlparse

# ---------------- helpers de arquivo ----------------

def read_text(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""

def read_lines(p: Path):
    return [l.strip() for l in read_text(p).splitlines() if l.strip()]

def first_line(p: Path) -> str:
    t = read_text(p).strip().splitlines()
    return t[0].strip() if t else ""

def load_json(p: Path):
    try:
        t = read_text(p).strip()
        return json.loads(t) if t else {}
    except Exception:
        return {}

# ---------------- datas e parsing ----------------

ISO_RX = re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(Z|\+\d{2}:\d{2})?')

def parse_any_datetime(s: str) -> Optional[datetime]:
    """
    Tenta vários formatos comuns de WHOIS/RDAP/openssl.
    Retorna timezone-aware em UTC.
    """
    s = s.strip()

    # 1) ISO 8601 (com ou sem Z/offset)
    m = ISO_RX.search(s)
    if m:
        try:
            dt = datetime.fromisoformat(m.group(1))
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass

    # 2) Opção openssl: "notAfter=Oct 12 12:34:56 2025 GMT"
    #    Formato: %b %d %H:%M:%S %Y GMT
    m2 = re.search(r'([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+GMT', s)
    if m2:
        try:
            dt = datetime.strptime(m2.group(1), "%b %d %H:%M:%S %Y")
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass

    # 3) Fallback só data: YYYY-MM-DD
    m3 = re.search(r'(\d{4}-\d{2}-\d{2})', s)
    if m3:
        try:
            dt = datetime.fromisoformat(m3.group(1) + "T00:00:00").replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            pass

    return None

def days_since(dt: datetime) -> Optional[int]:
    try:
        return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None

def days_until(dt: datetime) -> Optional[int]:
    try:
        return (dt - datetime.now(timezone.utc)).days
    except Exception:
        return None

def parse_creation_whois(whois_txt: str) -> Optional[datetime]:
    # tenta várias chaves comuns
    for pat in [
        r'Creation Date:\s*(.+)',
        r'Created On:\s*(.+)',
        r'Domain Registration Date:\s*(.+)',
        r'Registered On:\s*(.+)',
    ]:
        m = re.search(pat, whois_txt, re.IGNORECASE)
        if m:
            dt = parse_any_datetime(m.group(1))
            if dt: return dt
    return None

def parse_creation_rdap(rdap: dict) -> Optional[datetime]:
    # RDAP: events[ {eventAction: "registration", eventDate: "..."} ]
    events = rdap.get("events") or []
    for ev in events:
        action = (ev.get("eventAction") or "").lower()
        if "registration" in action or "create" in action:
            dt = parse_any_datetime(ev.get("eventDate") or "")
            if dt: return dt
    # fallback: try top-level "events" string or "eventDate"
    for k in ("eventDate", "registrationDate", "created"):
        dt = parse_any_datetime(str(rdap.get(k, "")))
        if dt: return dt
    return None

def parse_registrar(whois_grep: str) -> str:
    m = re.search(r'Registrar:\s*(.+)', whois_grep)
    return m.group(1).strip() if m else ""

def parse_http_timing(timing_txt: str) -> Tuple[Optional[int], Optional[str], Optional[float]]:
    # formato que o hip.sh grava:
    # CODE:200 REDIR:https://exemplo.com/ TIME_TOTAL:0.123s
    code = None
    redir = None
    total = None
    m = re.search(r'CODE:(\d+)', timing_txt)
    if m: code = int(m.group(1))
    m = re.search(r'REDIR:(\S*)', timing_txt)
    if m: redir = m.group(1) if m.group(1) != 'null' else None
    m = re.search(r'TIME_TOTAL:([\d\.]+)s', timing_txt)
    if m: total = float(m.group(1))
    return code, redir, total

def parse_last_http_headers(http_head_txt: str) -> dict:
    """
    Pega o ÚLTIMO bloco de headers (curl -I -L gera vários).
    """
    blocks = re.split(r'\r?\n\r?\n', http_head_txt.strip())
    if not blocks: return {}
    last = blocks[-1]
    headers = {}
    for line in last.splitlines():
        if line.lower().startswith('http/'):  # status line
            headers[':status'] = line.strip()
            continue
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    return headers

def domain_of(url: str) -> Optional[str]:
    try:
        p = urlparse(url)
        return p.hostname
    except Exception:
        return None

# ---------------- flags/format ----------------

def checkbox(cond: bool, msg: str) -> str:
    return f"- [ {'X' if cond else ' '} ] {msg}"

def fmt_list(name: str, items):
    return f"- {name}: {', '.join(items) if items else '(nenhum)'}"

# ---------------- localizar diretório do run ----------------

def find_latest_run(out_root: Path, domain: str) -> Optional[Path]:
    base = out_root / domain
    if not base.exists():
        return None
    # subpastas do tipo 20251003T033547Z
    subs = [p for p in base.iterdir() if p.is_dir() and re.match(r'^\d{8}T\d{6}Z$', p.name)]
    return max(subs) if subs else None

# ---------------- main ----------------

def main():
    ap = argparse.ArgumentParser(description="Sumariza um run do hip.sh em report.md")
    ap.add_argument("run_dir", nargs="?", help="Diretório do run (ex.: out/dominio/20251003T033547Z)")
    ap.add_argument("--latest", help="Usa o run mais recente de um domínio (ex.: --latest agendagabana.com.br)")
    ap.add_argument("--out-root", default="out", help="Raiz dos runs (default: out)")
    ap.add_argument("--stdout", action="store_true", help="Também imprimir no terminal")
    ap.add_argument("--output", default=None, help="Caminho do report (default: <run>/report.md)")
    args = ap.parse_args()

    if not args.run_dir and not args.latest:
        print("uso:\n  summarize_run.py <RUN_DIR>\n  summarize_run.py --latest <dominio>\n")
        sys.exit(2)

    if args.latest:
        run_dir = find_latest_run(Path(args.out_root), args.latest)
        if not run_dir:
            print(f"[erro] não achei runs para {args.latest} em {args.out_root}")
            sys.exit(2)
    else:
        run_dir = Path(args.run_dir).resolve()

    domain = first_line(run_dir / "domain.txt") or run_dir.parent.name

    # carregar peças
    rdap = load_json(run_dir / "rdap_domain.json")
    whois_full = read_text(run_dir / "whois_domain_full.txt")
    whois_grep = read_text(run_dir / "whois_domain_grep.txt")
    tls_txt = read_text(run_dir / "tls_cert.txt")
    http_head_txt = read_text(run_dir / "http_head.txt")
    http_timing_txt = read_text(run_dir / "http_timing.txt")

    # DNS
    ns = read_lines(run_dir / "dns_NS.txt")
    a4 = read_lines(run_dir / "ips_ipv4.txt")
    a6 = read_lines(run_dir / "ips_ipv6.txt")

    # MX / TXT / DMARC (arquivo único)
    email_dns = read_text(run_dir / "email_dns.txt")
    mx_lines = read_lines(run_dir / "dns_MX.txt") or re.findall(r'^\s*== MX ==\s*\n(.*?)\n\n', email_dns, re.S | re.M)
    # SPF/DMARC
    spf_records = re.findall(r'"[^"]*v=spf1[^"]*"', email_dns, re.I)
    dmarc_records = re.findall(r'"[^"]*v=DMARC1[^"]*"', email_dns, re.I)

    # CT logs
    crt_names = read_lines(run_dir / "crtsh_names.txt")

    # osint quick (opcional)
    osint = load_json(run_dir / "osint_quick_output.json")

    # traceroute/mtr (amostras)
    traceroute = read_text(run_dir / "traceroute.txt")
    mtr_report = read_text(run_dir / "mtr_report.txt")

    # heurísticas
    registrar = parse_registrar(whois_grep)
    dt_create = parse_creation_whois(whois_full) or parse_creation_rdap(rdap)
    age_days = days_since(dt_create) if dt_create else None

    # TLS
    tls_issuer = ""
    m = re.search(r'issuer=(.*)', tls_txt)
    if m: tls_issuer = m.group(1).strip()

    not_before = None
    not_after = None
    for line in tls_txt.splitlines():
        if "notBefore=" in line:
            not_before = parse_any_datetime(line.split("=",1)[1])
        if "notAfter=" in line:
            not_after = parse_any_datetime(line.split("=",1)[1])
    days_to_expire = days_until(not_after) if not_after else None

    # HTTP
    code, redir, total = parse_http_timing(http_timing_txt)
    last_headers = parse_last_http_headers(http_head_txt)
    server_hdr = last_headers.get("server")
    hsts_hdr = last_headers.get("strict-transport-security")
    final_status = last_headers.get(":status")

    # Cloudflare heurística simples
    uses_cloudflare = any("cloudflare" in x.lower() for x in ns)
    for ip in a4:
        whois_ip = read_text(run_dir / f"whois_ip_{ip}.txt").lower()
        if "cloudflare" in whois_ip:
            uses_cloudflare = True
            break

    has_mx = bool(mx_lines)
    has_spf = bool(spf_records)
    has_dmarc = bool(dmarc_records)

    redir_cross_domain = False
    if redir:
        rd_host = domain_of(redir)
        if rd_host and rd_host.lower() != domain.lower():
            redir_cross_domain = True

    # DNS tipos encontrados (com base nos arquivos presentes)
    dns_files = sorted([p.name for p in run_dir.glob("dns_*.txt")])

    # montar relatório
    out = []
    out.append(f"# OSINT – {domain}\n")
    out.append("## DNS / Infra")
    out.append(fmt_list("NS", ns))
    out.append(fmt_list("IPv4", a4))
    out.append(fmt_list("IPv6", a6))
    out.append(fmt_list("MX", mx_lines))
    out.append(f"- Arquivos DNS coletados: {', '.join(dns_files) if dns_files else '(nenhum)'}")
    out.append("")

    out.append("## WHOIS / RDAP")
    out.append(f"- Registrar: {registrar or '(desconhecido)'}")
    if dt_create:
        out.append(f"- Criação: {dt_create.isoformat()}  (≈ {age_days} dias)")
    else:
        out.append("- Criação: (não encontrado)")
    out.append("")

    out.append("## HTTP")
    if final_status: out.append(f"- Status final: {final_status}")
    if code is not None: out.append(f"- CODE (curl timing): {code}")
    if total is not None: out.append(f"- Tempo total: {total:.3f}s")
    out.append(f"- Server: {server_hdr or '(?)'}")
    out.append(f"- HSTS: {hsts_hdr or '(ausente)'}")
    if redir:
        out.append(f"- Redirect final: {redir}")
    out.append("")

    out.append("## TLS")
    if not_before: out.append(f"- notBefore: {not_before.isoformat()}")
    if not_after:  out.append(f"- notAfter:  {not_after.isoformat()}  (faltam ~{days_to_expire} dias)")
    out.append(f"- Emissor: {tls_issuer or '(?)'}")
    out.append("")

    out.append("## E-mail / Políticas")
    out.append(f"- SPF: {'presente' if has_spf else 'ausente'}")
    if spf_records[:2]:
        out.append("  - amostras: " + "; ".join(spf_records[:2]))
    out.append(f"- DMARC: {'presente' if has_dmarc else 'ausente'}")
    if dmarc_records[:2]:
        out.append("  - amostras: " + "; ".join(dmarc_records[:2]))
    out.append("")

    out.append("## Certificados (CT logs)")
    out.append(f"- Entradas únicas: {len(crt_names)}")
    if crt_names[:10]:
        out.append("  - amostras: " + ", ".join(crt_names[:10]))
    out.append("")

    # traceroute/mtr (amostra)
    if traceroute.strip():
        sample = "\n".join(traceroute.splitlines()[:10])
        out.append("## Traceroute (amostra)")
        out.append("```")
        out.append(sample)
        out.append("```")
        out.append("")
    if mtr_report.strip():
        sample = "\n".join(mtr_report.splitlines()[:12])
        out.append("## MTR (amostra)")
        out.append("```")
        out.append(sample)
        out.append("```")
        out.append("")

    # Sinais rápidos
    out.append("## Sinais rápidos")
    out.append(checkbox(age_days is not None and age_days <= 60, "Domínio muito novo (≤ 60 dias)"))
    out.append(checkbox(uses_cloudflare, "NS/IP sugerem Cloudflare/CDN"))
    out.append(checkbox(not has_mx, "Sem MX (domínio não recebe e-mail)"))
    out.append(checkbox(not has_spf, "Sem SPF"))
    out.append(checkbox(not has_dmarc, "Sem DMARC"))
    out.append(checkbox(days_to_expire is not None and days_to_expire <= 15, "Certificado TLS vence em ≤ 15 dias"))
    out.append(checkbox(redir_cross_domain, "Redirect final aponta para outro domínio"))
    out.append("")

    # Fontes
    out.append("## Fontes")
    out.append(f"- {run_dir}/whois_domain_full.txt")
    out.append(f"- {run_dir}/rdap_domain.json")
    out.append(f"- {run_dir}/dns_*.txt, email_dns.txt, tls_cert.txt")
    out.append(f"- {run_dir}/http_*.txt, crtsh_*.txt, traceroute.txt, mtr_report.txt")
    out.append("")

    out_md = "\n".join(out)
    out_path = Path(args.output) if args.output else (run_dir / "report.md")
    out_path.write_text(out_md, encoding="utf-8")

    if args.stdout:
        print(out_md)
    else:
        print(f"OK -> {out_path}")

if __name__ == "__main__":
    main()