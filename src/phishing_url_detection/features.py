from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import urlsplit

import numpy as np
import tldextract

from .canonical import canonicalize

_TLD = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

BRANDS: tuple[str, ...] = (
    "paypal",
    "apple",
    "microsoft",
    "google",
    "amazon",
    "facebook",
    "instagram",
    "linkedin",
    "netflix",
    "coinbase",
    "docusign",
    "dropbox",
    "office365",
    "outlook",
    "icloud",
    "steam",
    "github",
    "binance",
    "chase",
    "wellsfargo",
    "citibank",
    "bankofamerica",
    "ebay",
    "walmart",
    "spotify",
    "notion",
    "figma",
    "cloudflare",
    "reddit",
    "youtube",
    "wikipedia",
    "yahoo",
    "adobe",
    "whatsapp",
    "telegram",
    "fedex",
    "usps",
    "twitch",
    "etsy",
    "bestbuy",
    "homedepot",
    "trello",
)
BRANDS_SET: frozenset[str] = frozenset(BRANDS)

SAFE_BRAND_SUBDOMAINS: frozenset[str] = frozenset(
    {
        "",
        "www",
        "www2",
        "www3",
        "docs",
        "drive",
        "mail",
        "accounts",
        "support",
        "help",
        "cloud",
        "login",
        "auth",
        "app",
        "api",
        "m",
        "mobile",
        "open",
        "shop",
        "store",
        "pay",
        "portal",
        "my",
        "developer",
        "developers",
        "dev",
        "status",
        "blog",
        "news",
        "en",
        "us",
        "uk",
        "de",
        "fr",
        "es",
        "community",
        "outlook",
        "office",
        "admin",
        "console",
        "play",
        "maps",
        "calendar",
        "meet",
        "photos",
        "translate",
        "search",
        "scholar",
        "music",
        "tv",
        "video",
        "studio",
        "books",
        "flights",
        "finance",
        "workspace",
        "business",
        "enterprise",
        "about",
        "careers",
        "investors",
        "press",
        "security",
        "privacy",
        "legal",
        "terms",
        "download",
        "downloads",
        "updates",
        "cdn",
        "static",
        "assets",
        "images",
        "img",
        "media",
        "files",
        "share",
        "web",
        "online",
        "id",
        "signin",
        "signup",
        "register",
        "checkout",
        "cart",
        "order",
        "orders",
        "track",
        "tracking",
        "billing",
        "account",
        "profile",
        "settings",
        "dashboard",
        "home",
        "index",
    }
)

SUSPICIOUS: tuple[str, ...] = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "signin",
    "confirm",
    "wallet",
    "password",
    "credential",
    "billing",
    "unlock",
    "recover",
    "authenticate",
    "webscr",
    "suspend",
    "alert",
    "validate",
    "banking",
    "auth",
    "owa",
    "cgi-bin",
)

SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "lnkd.in",
        "youtu.be",
        "s.id",
        "v.gd",
        "bl.ink",
        "clck.ru",
        "q.gs",
        "x.co",
        "short.io",
    }
)

PAAS_HOSTS: frozenset[str] = frozenset(
    {
        "github.io",
        "netlify.app",
        "web.app",
        "firebaseapp.com",
        "pages.dev",
        "vercel.app",
        "blogspot.com",
        "wordpress.com",
        "wixsite.com",
        "weebly.com",
        "duckdns.org",
        "ngrok.io",
        "ngrok-free.app",
        "workers.dev",
        "herokuapp.com",
        "azurewebsites.net",
        "cloudfront.net",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "surge.sh",
        "glitch.me",
        "replit.dev",
        "render.com",
        "fly.dev",
        "webnode.page",
        "strikinglydns.com",
        "000webhostapp.com",
        "sites.google.com",
        "forms.gle",
        "linktr.ee",
        "carrd.co",
        "notion.site",
        "godaddysites.com",
        "ddns.net",
        "no-ip.org",
        "hopto.org",
        "serveo.net",
        "trycloudflare.com",
        "myshopify.com",
    }
)

RISKY_TLDS: frozenset[str] = frozenset(
    {
        "top",
        "xyz",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "pw",
        "cc",
        "cn",
        "ru",
        "buzz",
        "icu",
        "club",
        "online",
        "site",
        "website",
        "space",
        "info",
        "click",
        "link",
        "work",
        "support",
        "shop",
        "vip",
        "loan",
        "win",
        "bid",
        "stream",
        "download",
        "racing",
        "review",
        "date",
        "trade",
        "accountant",
        "science",
        "party",
        "men",
        "kim",
        "pro",
        "monster",
        "cfd",
        "sbs",
        "cyou",
        "quest",
        "rest",
        "bar",
        "lat",
        "mov",
    }
)

TRUSTED_TLDS: frozenset[str] = frozenset(
    {"edu", "gov", "mil", "ac.uk", "gov.uk", "edu.au", "edu.eg", "org"}
)

_RE_ALPHA = re.compile(r"[A-Za-z]+")
_RE_DIGIT = re.compile(r"\d+")
_RE_TOKEN = re.compile(r"[A-Za-z0-9]+")
_RE_SUSP_EXT = re.compile(
    r"\.(?:php|asp|aspx|jsp|cgi|exe|zip|rar|scr|apk|bat|cmd|msi)(?:\?|$)", re.I
)


def _shannon_entropy(s: str) -> float:
    n = len(s)
    if n == 0:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    inv_n = 1.0 / n
    return -sum((c * inv_n) * math.log2(c * inv_n) for c in counts.values())


def _parts(u: str):
    c = canonicalize(u)
    p = urlsplit(c if "://" in c else "//" + c)
    host = p.hostname or ""
    ex = _TLD(host)
    reg = ".".join(x for x in (ex.domain, ex.suffix) if x)
    return c, p, host, ex, reg


def registrable_domain(u: str) -> str:
    return _parts(u)[4]


def tld_values(urls: list[str]) -> list[str]:
    return [(_parts(u)[3].suffix or "unknown").lower() for u in urls]


def split_url_views(urls: list[str]) -> tuple[list[str], list[str], list[str]]:
    """Split canonical URLs into (structured_host_view, path_query_view, full_url_view).

    The host view explicitly marks subdomain vs registrable domain vs TLD boundaries
    (`^{sub}|@{dom}.{suf}$`) so char n-grams distinguish `apple.com` (exact reg domain)
    from `apple.com.evil.top` (brand in subdomain) and `apple-verify.com` (combo-squat).
    """
    hosts: list[str] = []
    pqs: list[str] = []
    fulls: list[str] = []
    host_cache: dict[str, str] = {}
    for u in urls:
        low = u.lower()
        idx = low.find("/")
        qidx = low.find("?")
        cut = idx if idx != -1 and (qidx == -1 or idx < qidx) else qidx
        if cut == -1:
            raw_host = low
            pqs.append("")
        else:
            raw_host = low[:cut]
            pqs.append(low[cut:])
        # Strip userinfo/port for TLD extraction
        clean_host = raw_host.rsplit("@", 1)[-1].split(":", 1)[0]
        tagged = host_cache.get(clean_host)
        if tagged is None:
            ex = _TLD(clean_host)
            tagged = f"^{ex.subdomain}|@{ex.domain}.{ex.suffix}$"
            host_cache[clean_host] = tagged
        hosts.append(tagged)
        fulls.append(low)
    return hosts, pqs, fulls


FEATURE_NAMES: list[str] = [
    # Lengths & ratios (12)
    "url_length",
    "host_length",
    "domain_length",
    "subdomain_length",
    "tld_length",
    "path_length",
    "query_length",
    "host_to_url_ratio",
    "path_to_url_ratio",
    "query_to_url_ratio",
    "has_path",
    "has_query",
    # Component entropies (4)
    "url_entropy",
    "host_entropy",
    "path_entropy",
    "query_entropy",
    # Character counts & ratios per component (14)
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_digits",
    "digit_ratio",
    "special_ratio",
    "host_digit_ratio",
    "host_hyphen_density",
    "host_dot_count",
    "path_digit_ratio",
    "path_hyphen_density",
    "path_special_ratio",
    "percent_ratio",
    # Structural & protocol indicators (10)
    "subdomain_count",
    "path_depth",
    "param_count",
    "has_ip",
    "has_punycode",
    "has_port",
    "has_at",
    "has_double_slash_in_path",
    "is_shortener",
    "is_paas_host",
    # TLD, keyword & brand indicators (10)
    "is_risky_tld",
    "is_trusted_tld",
    "host_keyword_count",
    "path_keyword_count",
    "query_keyword_count",
    "brand_is_exact_reg_domain",
    "brand_in_subdomain",
    "brand_in_domain_not_exact",
    "brand_in_path_not_reg_domain",
    "typo_brand_distance",
    # Token & character-class statistics (8)
    "longest_alpha_run",
    "longest_digit_run",
    "vowel_consonant_ratio",
    "class_transitions",
    "url_token_count",
    "max_token_length",
    "mean_token_length",
    "has_suspicious_ext",
]


def feature_names() -> list[str]:
    return list(FEATURE_NAMES)


def _is_paas(hostlow: str, reglow: str, suffixlow: str) -> int:
    if reglow in PAAS_HOSTS or suffixlow in PAAS_HOSTS:
        return 1
    for p in PAAS_HOSTS:
        if hostlow == p or hostlow.endswith("." + p):
            return 1
    return 0


def _brand_features(
    domlow: str, sublow: str, pqlow: str
) -> tuple[int, int, int, int, int]:
    """Compute exact-brand, subdomain-impersonation, combo-squat, path-brand, and typo distance."""
    if domlow in BRANDS_SET:
        if not sublow:
            exact = 1
        else:
            parts = [s for s in sublow.split(".") if s]
            exact = int(all(s in SAFE_BRAND_SUBDOMAINS for s in parts))
    else:
        exact = 0

    brand_in_sub = sum(1 for b in BRANDS if b in sublow and domlow != b)
    brand_in_dom_not_exact = sum(1 for b in BRANDS if b in domlow and domlow != b)
    brand_in_path = sum(1 for b in BRANDS if b in pqlow and domlow != b)

    if domlow in BRANDS_SET or not domlow:
        typo = 20
    else:
        typo = 20
        dlen = len(domlow)
        for b2 in BRANDS:
            diff_len = abs(dlen - len(b2))
            if diff_len >= typo:
                continue
            dist = sum(a != b for a, b in zip(domlow, b2)) + diff_len
            if dist < typo:
                typo = dist
    return exact, brand_in_sub, brand_in_dom_not_exact, brand_in_path, typo


def featurize_one(u: str) -> np.ndarray:
    c, p, host, ex, reg = _parts(u)
    path = p.path or ""
    query = p.query or ""
    hostlow = host.lower()
    domlow = (ex.domain or "").lower()
    sublow = (ex.subdomain or "").lower()
    suffixlow = (ex.suffix or "").lower()
    reglow = reg.lower()
    pathlow = path.lower()
    querylow = query.lower()
    pqlow = f"{pathlow}?{querylow}" if querylow else pathlow

    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    try:
        has_port = int(p.port is not None)
    except ValueError:
        has_port = 0

    clen = len(c)
    chars = max(1, clen)
    hlen = len(host)
    hchars = max(1, hlen)
    plen = len(path)
    pchars = max(1, plen)
    qlen = len(query)

    digits = sum(ch.isdigit() for ch in c)
    special = sum(not ch.isalnum() for ch in c)
    h_digits = sum(ch.isdigit() for ch in host)
    p_digits = sum(ch.isdigit() for ch in path)
    p_special = sum(not ch.isalnum() for ch in path)

    vowels = sum(ch in "aeiou" for ch in hostlow)
    consonants = sum(ch.isalpha() and ch not in "aeiou" for ch in hostlow)

    alpha_runs = [len(x) for x in _RE_ALPHA.findall(c)]
    digit_runs = [len(x) for x in _RE_DIGIT.findall(c)]
    tokens = _RE_TOKEN.findall(c)
    tok_lens = [len(t) for t in tokens]

    transitions = sum(
        a.isalpha() != b.isalpha() and a.isalnum() and b.isalnum()
        for a, b in zip(c, c[1:])
    )

    exact_brand, brand_in_sub, brand_in_dom_not_exact, brand_in_path, typo = (
        _brand_features(domlow, sublow, pqlow)
    )

    is_shortener = int(reglow in SHORTENERS)
    is_paas = _is_paas(hostlow, reglow, suffixlow)
    is_risky_tld = int(suffixlow in RISKY_TLDS)
    is_trusted_tld = int(
        suffixlow in TRUSTED_TLDS
        or suffixlow.startswith(("edu.", "gov.", "ac.", "mil."))
    )

    sub_count = len([x for x in sublow.split(".") if x]) if sublow else 0
    path_depth = len([x for x in path.split("/") if x])
    param_count = len([x for x in query.split("&") if x]) if query else 0

    return np.array(
        [
            # Lengths & ratios (12)
            clen,
            hlen,
            len(domlow),
            len(sublow),
            len(suffixlow),
            plen,
            qlen,
            hlen / chars,
            plen / chars,
            qlen / chars,
            int(plen > 0),
            int(qlen > 0),
            # Component entropies (4)
            _shannon_entropy(c),
            _shannon_entropy(hostlow),
            _shannon_entropy(pathlow),
            _shannon_entropy(querylow),
            # Character counts & ratios per component (14)
            c.count("."),
            c.count("-"),
            c.count("_"),
            c.count("/"),
            digits,
            digits / chars,
            special / chars,
            h_digits / hchars,
            host.count("-") / hchars,
            host.count("."),
            p_digits / pchars if plen else 0.0,
            path.count("-") / pchars if plen else 0.0,
            p_special / pchars if plen else 0.0,
            c.count("%") / chars,
            # Structural & protocol indicators (10)
            sub_count,
            path_depth,
            param_count,
            has_ip,
            int("xn--" in hostlow),
            has_port,
            int("@" in p.netloc),
            int("//" in path),
            is_shortener,
            is_paas,
            # TLD, keyword & brand indicators (10)
            is_risky_tld,
            is_trusted_tld,
            sum(k in hostlow for k in SUSPICIOUS),
            sum(k in pathlow for k in SUSPICIOUS),
            sum(k in querylow for k in SUSPICIOUS),
            exact_brand,
            brand_in_sub,
            brand_in_dom_not_exact,
            brand_in_path,
            typo,
            # Token & character-class statistics (8)
            max(alpha_runs) if alpha_runs else 0,
            max(digit_runs) if digit_runs else 0,
            vowels / max(1, consonants),
            transitions,
            len(tok_lens),
            max(tok_lens) if tok_lens else 0,
            (sum(tok_lens) / len(tok_lens)) if tok_lens else 0.0,
            int(bool(_RE_SUSP_EXT.search(pathlow))),
        ],
        dtype=np.float32,
    )


def featurize(urls: list[str]) -> np.ndarray:
    if not urls:
        return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32)
    return np.vstack([featurize_one(x) for x in urls]).astype(np.float32)


def structural_meta_features(X: np.ndarray) -> np.ndarray:
    """Extract key structural indicators from the lexical feature matrix for the meta-learner."""
    idx_exact = FEATURE_NAMES.index("brand_is_exact_reg_domain")
    idx_bsub = FEATURE_NAMES.index("brand_in_subdomain")
    idx_bdom = FEATURE_NAMES.index("brand_in_domain_not_exact")
    idx_hkw = FEATURE_NAMES.index("host_keyword_count")
    idx_pkw = FEATURE_NAMES.index("path_keyword_count")
    idx_path = FEATURE_NAMES.index("has_path")
    idx_short = FEATURE_NAMES.index("is_shortener")
    idx_ip = FEATURE_NAMES.index("has_ip")
    idx_paas = FEATURE_NAMES.index("is_paas_host")
    idx_risky = FEATURE_NAMES.index("is_risky_tld")

    brand_impersonation = ((X[:, idx_bsub] > 0) | (X[:, idx_bdom] > 0)).astype(np.float32)
    brand_kw_combo = (
        (brand_impersonation > 0) & ((X[:, idx_hkw] + X[:, idx_pkw]) > 0)
    ).astype(np.float32)

    return np.column_stack(
        [
            X[:, idx_exact],
            brand_impersonation,
            brand_kw_combo,
            X[:, idx_path],
            X[:, idx_short],
            X[:, idx_ip],
            X[:, idx_paas],
            X[:, idx_risky],
        ]
    ).astype(np.float32)


class TLDRiskEncoder:
    """Smoothed target-rate and log-frequency encoder for TLDs, fit strictly on training folds."""

    def __init__(self, smoothing: float = 20.0):
        self.smoothing = float(smoothing)
        self.prior_: float = 0.5
        self.risk_map_: dict[str, float] = {}
        self.freq_map_: dict[str, float] = {}

    def fit(
        self,
        tlds: list[str],
        y: np.ndarray,
        sample_weight: np.ndarray | None = None,
    ) -> TLDRiskEncoder:
        y_arr = np.asarray(y, dtype=np.float64)
        w_arr = (
            np.ones_like(y_arr)
            if sample_weight is None
            else np.asarray(sample_weight, dtype=np.float64)
        )
        total_w = max(1e-9, float(w_arr.sum()))
        self.prior_ = float((y_arr * w_arr).sum() / total_w)

        pos_sum: dict[str, float] = {}
        tot_sum: dict[str, float] = {}
        raw_cnt: dict[str, int] = {}
        for t, yi, wi in zip(tlds, y_arr, w_arr):
            key = (t or "unknown").lower()
            raw_cnt[key] = raw_cnt.get(key, 0) + 1
            if wi > 0:
                tot_sum[key] = tot_sum.get(key, 0.0) + wi
                pos_sum[key] = pos_sum.get(key, 0.0) + yi * wi

        m = self.smoothing
        self.risk_map_ = {
            k: float((pos_sum.get(k, 0.0) + m * self.prior_) / (tot_sum.get(k, 0.0) + m))
            for k in raw_cnt
        }
        self.freq_map_ = {k: float(math.log1p(c)) for k, c in raw_cnt.items()}
        return self

    def transform(self, tlds: list[str]) -> np.ndarray:
        out = np.empty((len(tlds), 2), dtype=np.float32)
        prior = self.prior_
        rmap = self.risk_map_
        fmap = self.freq_map_
        for i, t in enumerate(tlds):
            key = (t or "unknown").lower()
            out[i, 0] = rmap.get(key, prior)
            out[i, 1] = fmap.get(key, 0.0)
        return out


def _human_feature_label(name: str, val: float) -> str:
    labels = {
        "brand_in_subdomain": f"brand name appears in subdomain outside registrable domain ({int(val)})",
        "brand_in_domain_not_exact": f"brand name embedded in non-exact domain ({int(val)})",
        "brand_is_exact_reg_domain": "exact known brand registrable domain",
        "has_ip": "numeric IP address used as host",
        "has_punycode": "punycode (xn--) encoding in host",
        "is_risky_tld": "high-risk top-level domain",
        "is_paas_host": "hosted on free PaaS / dynamic-DNS platform",
        "is_shortener": "URL shortener domain",
        "host_keyword_count": f"suspicious credential/urgency keywords in host ({int(val)})",
        "path_keyword_count": f"suspicious credential/urgency keywords in path ({int(val)})",
        "query_keyword_count": f"suspicious credential/urgency keywords in query ({int(val)})",
        "has_suspicious_ext": "suspicious executable/script file extension in path",
        "tld_oof_risk": f"TLD historical phishing rate ({val:.2f})",
        "host_entropy": f"elevated host character entropy ({val:.2f})",
        "url_entropy": f"elevated URL character entropy ({val:.2f})",
        "subdomain_count": f"deep subdomain nesting ({int(val)} levels)",
        "host_hyphen_density": f"high hyphen density in host ({val:.2f})",
    }
    return labels.get(name, f"lexical feature {name}={val:.2f}")


def reasons(u: str, model: dict | None = None, x_full: np.ndarray | None = None) -> list[str]:
    """Deduce human-readable drivers of the score.

    Combines deterministic lexical/brand heuristics, top positive char/token n-gram
    attributions from the linear text model, and top TreeSHAP lexical contributions
    from LightGBM when a trained bundle is provided.
    """
    c, p, h, ex, reg = _parts(u)
    hostlow = h.lower()
    domlow = (ex.domain or "").lower()
    sublow = (ex.subdomain or "").lower()
    suffixlow = (ex.suffix or "").lower()
    pqlow = ((p.path or "") + "?" + (p.query or "")).lower()
    out: list[str] = []

    exact_brand, brand_in_sub, brand_in_dom_not_exact, brand_in_path, _ = (
        _brand_features(domlow, sublow, pqlow)
    )
    if brand_in_sub > 0:
        out.append("brand name appears in subdomain outside its registrable domain")
    elif brand_in_dom_not_exact > 0:
        out.append("brand name embedded inside a non-exact registrable domain")
    elif brand_in_path > 0 and exact_brand == 0:
        out.append("brand name appears in path outside its registrable domain")

    if any(k in hostlow or k in pqlow for k in SUSPICIOUS) and exact_brand == 0:
        out.append("contains a credential or urgency keyword")
    try:
        ipaddress.ip_address(h)
        out.append("uses a numeric IP host")
    except ValueError:
        pass
    if "xn--" in hostlow:
        out.append("uses punycode in the host")
    if reg.lower() in SHORTENERS:
        out.append("uses a URL shortener domain")
    if _is_paas(hostlow, reg.lower(), suffixlow):
        out.append("hosted on a free PaaS or dynamic-DNS domain")
    if suffixlow in RISKY_TLDS:
        out.append(f"uses high-risk TLD .{suffixlow}")
    if h.count("-") >= 2 and exact_brand == 0:
        out.append("host has unusually many hyphens")
    if len(c) > 120:
        out.append("unusually long URL")

    if model is not None:
        # 1) Top positive n-gram attributions from multi-view or single TF-IDF linear model
        try:
            lr = model.get("lr")
            if lr is not None:
                if "tfidf_host" in model:
                    hosts, pqs, fulls = split_url_views([c])
                    from scipy.sparse import hstack as sp_hstack

                    vh = model["tfidf_host"]
                    vp = model["tfidf_path"]
                    vt = model["tfidf_tok"]
                    X_txt = sp_hstack(
                        [vh.transform(hosts), vp.transform(pqs), vt.transform(fulls)],
                        format="csr",
                    )
                    names = np.concatenate(
                        [
                            np.char.add("host:", vh.get_feature_names_out()),
                            np.char.add("path:", vp.get_feature_names_out()),
                            np.char.add("tok:", vt.get_feature_names_out()),
                        ]
                    )
                elif "tfidf" in model:
                    X_txt = model["tfidf"].transform([c.lower()])
                    names = model["tfidf"].get_feature_names_out()
                else:
                    X_txt = None
                    names = None

                if X_txt is not None and names is not None:
                    coeff = lr.coef_[0]
                    # Compute only on non-zero indices for O(nnz) speed
                    nz_idx = X_txt.indices
                    nz_val = X_txt.data
                    contribs = coeff[nz_idx] * nz_val
                    pos_mask = contribs > 0
                    if np.any(pos_mask):
                        pos_idx = nz_idx[pos_mask]
                        pos_c = contribs[pos_mask]
                        order = np.argsort(pos_c)[::-1][:2]
                        for k in order:
                            gram = str(names[pos_idx[k]])
                            val = float(pos_c[k])
                            out.append(
                                f"character pattern {gram!r} resembles known phishing URLs (contribution {val:.2f})"
                            )
        except Exception:
            pass

        # 2) Top TreeSHAP lexical feature attributions from LightGBM
        try:
            lgbm = model.get("lgbm")
            if lgbm is not None and x_full is not None:
                shap_vals = lgbm.booster_.predict(x_full, pred_contrib=True)[0, :-1]
                fnames = list(model.get("feature_names") or FEATURE_NAMES)
                if len(shap_vals) == len(fnames):
                    order = np.argsort(shap_vals)[::-1]
                    added = 0
                    for idx in order:
                        if shap_vals[idx] <= 0.15:
                            break
                        fname = fnames[idx]
                        fval = float(x_full[0, idx])
                        out.append(
                            f"lexical driver: {_human_feature_label(fname, fval)} (SHAP +{shap_vals[idx]:.2f})"
                        )
                        added += 1
                        if added >= 2:
                            break
        except Exception:
            pass

    # Deduplicate while preserving order
    deduped: list[str] = []
    seen_r: set[str] = set()
    for item in out:
        if item not in seen_r:
            seen_r.add(item)
            deduped.append(item)
    return deduped[:6]
