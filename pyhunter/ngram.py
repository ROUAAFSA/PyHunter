"""Character-bigram model used to spot algorithmically generated domain names (DGA).

The model is trained at import time on a small built-in vocabulary (English, French and
technical words). Score = mean log2 probability per bigram: natural names score higher
(closer to 0), random strings score lower. It is a lightweight heuristic: it works on
English-like names and gives false positives on short brand names and random-looking
CDN hostnames, which is why rules can exclude known suffixes.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict

CORPUS = """
the be to of and a in that have it for not on with he as you do at this but his by from they we say her
she or an will my one all would there their what so up out if about who get which go me when make can like
time no just him know take people into year your good some could them see other than then now look only come
its over think also back after use two how our work first well way even new want because any these give day
most us mail update cloud portal intranet wiki calendar files login news static api docs support office backup
monitor mirror service server system network secure account security online store shop market media video music
photo image picture game sport travel hotel flight health medical hospital school university college student
teacher library research science technology computer software hardware internet website page home business
company group team project design studio digital data analytics solution consulting finance bank insurance
credit payment invoice order delivery product customer client partner member community forum blog journal
magazine press radio television channel stream download upload share social friend family house garden kitchen
food recipe restaurant coffee tea water energy power solar wind green blue red black white yellow orange purple
summer winter spring autumn morning evening night weekend holiday birthday wedding party festival concert theater
cinema museum gallery art culture history nature mountain river ocean island forest city village street road
bridge station airport harbor port border country nation world global local national international regional
government ministry agency bureau council committee office department division section center central north
south east west upper lower inner outer front rear main primary secondary global public private personal
professional academic official general special standard premium basic advanced modern classic future smart
quick simple easy fast free open direct instant express rapid daily weekly monthly annual report review guide
manual tutorial course lesson training learning education knowledge wisdom truth freedom justice peace
courage honor respect trust faith hope love joy happy lucky bright clear clean fresh pure natural organic
maison jardin cuisine ecole universite ville pays monde bonjour merci avenir sante banque assurance voyage
entreprise societe service client produit commande livraison paiement compte securite reseau serveur
tunisie tunis carthage sousse sfax bizerte kairouan djerba hammamet
login logout admin user users password token session cookie cache proxy gateway router switch firewall
domain host hosts hosting address email message messages chat call meeting conference webinar
cdn edge node nodes cluster storage database table query index search filter sort stats metrics logs
update updates upgrade patch release version build deploy install setup config settings preferences
profile avatar notification alerts alert warning error status health check ping time clock calendar
weather forecast map maps location places traffic transport train bus metro taxi bike car truck ship
amazon google microsoft apple facebook twitter linkedin youtube github gitlab paypal netflix spotify dropbox
cloudflare akamai fastly azure oracle cisco vmware redhat ubuntu debian windows android mobile phone tablet
laptop desktop monitor keyboard mouse camera printer scanner speaker headphone battery charger cable
"""
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-"
_START, _END = "^", "$"
_SYMBOLS = ALPHABET + _END
_K = 0.05  # additive smoothing


def _train() -> tuple[dict, dict]:
    counts: dict[str, Counter] = defaultdict(Counter)
    for word in CORPUS.split():
        w = "".join(c for c in word.lower() if c in ALPHABET)
        if not w:
            continue
        seq = _START + w + _END
        for a, b in zip(seq, seq[1:]):
            counts[a][b] += 1
    return counts, {a: sum(c.values()) for a, c in counts.items()}


_COUNTS, _TOTALS = _train()


def score(label: str) -> float:
    """Mean log2 bigram probability of a label (higher = more natural)."""
    w = "".join(c for c in label.lower() if c in ALPHABET)
    if not w:
        return -99.0
    seq = _START + w + _END
    total = 0.0
    for a, b in zip(seq, seq[1:]):
        num = _COUNTS.get(a, {}).get(b, 0) + _K
        den = _TOTALS.get(a, 0) + _K * len(_SYMBOLS)
        total += math.log2(num / den)
    return total / (len(seq) - 1)


def second_level_label(name: str) -> str:
    """Label just left of the public suffix (approximation: the second-to-last label)."""
    parts = name.lower().rstrip(".").split(".")
    return parts[-2] if len(parts) >= 2 else parts[0]
