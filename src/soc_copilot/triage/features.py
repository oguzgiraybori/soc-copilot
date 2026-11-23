"""Layer 1 triage features: Alert -> feature dict -> sparse vector (R4.1, R4.4).

What the classifier looks at, and why
-------------------------------------
A Wazuh alert already says a lot about itself: which rule fired (id, level, groups),
which decoder parsed the log, which host it came from, and whether the rule maps to
a MITRE ATT&CK technique. We add whether the user is root, whether there is a
command line, and two pieces of *context*, because an attack differs from background
noise mostly in how its alerts cluster:

* ``burst_60s``: how many alerts the same host produced in the previous 60 s (an
  operator running discovery commands makes a burst; cron does not);
* ``novel_rule_on_host``: is this the first time this rule fires on this host in the
  run (an attacker makes a host do things it does not normally do).

Finally, the words of the command line and file path (``whoami``, ``passwd``, ``tmp``)
are hashed into a fixed number of columns, so a word never seen in training cannot
break the model. ``full_log`` is deliberately NOT used: for web access logs it is mostly
client IPs, timestamps and user agents, and the model would learn run-specific noise
instead of behaviour.

Live and training use the same code (R4.3 asks for honest held-out numbers, so the
features must not differ between the two): ``FeatureExtractor`` keeps the small
per-host context and must see alerts in time order; ``run_features`` replays one saved
run through a fresh extractor exactly as the live pipeline would have seen it.

Explainability: ``AlertVectorizer`` turns feature dicts into one sparse matrix
(``DictVectorizer`` for the named features, ``FeatureHasher`` for the words) and can name
every column, so the logistic regression's largest weights can be listed in the report
(``TriageModel.top_features``).
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any

import numpy as np
import scipy.sparse as sp
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction import DictVectorizer, FeatureHasher

from soc_copilot.models import Alert

#: Alerts on the same host within this many seconds count towards ``burst_60s``.
BURST_WINDOW_S = 60.0
#: Burst counts are capped here and scaled to 0..1 (20 or more alerts a minute = full burst).
BURST_CAP = 20
#: Wazuh rule levels go from 0 to 15; scaled to 0..1 like the other features.
MAX_RULE_LEVEL = 15
#: At most this many distinct words per field (bounded cost per alert, R4.4).
MAX_TOKENS_PER_FIELD = 64
#: Number of hashed columns for the words of command lines and file paths. Large enough
#: that two words rarely share a column (the vocabulary of the range is a few thousand words).
N_HASH_FEATURES = 2**16

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def tokenize(text: str | None) -> list[str]:
    """Distinct lowercase words of ``text``, split on anything that is not a letter or digit.

    Pure numbers (PIDs, ports, sizes, IP octets) are dropped: they change from run to
    run and would only teach the model noise.
    """
    if not text:
        return []
    words = [w for w in _NON_ALNUM.split(text.lower()) if w and not w.isdigit()]
    return list(dict.fromkeys(words))[:MAX_TOKENS_PER_FIELD]  # dedupe, keep order


def alert_tokens(alert: Alert) -> list[str]:
    """Words of the command line and file path, prefixed by field ("cmd:whoami", "path:shadow").

    Both fields are attacker-controlled (R9.1): here they are only hashed into feature
    columns, never interpreted.
    """
    return [f"cmd:{w}" for w in tokenize(alert.command)] + [
        f"path:{w}" for w in tokenize(alert.file_path)
    ]


class FeatureExtractor:
    """Turns alerts into feature dicts, remembering a little per-host context.

    The state is small and bounded (R4.4): the times of each host's alerts of the last
    60 s, and the set of (host, rule_id) pairs seen so far. Feed alerts in time order and
    call ``reset()`` when a new run starts.
    """

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Forget everything (start of a new run or replay)."""
        self._recent: dict[str, deque[float]] = {}  # host -> epoch seconds of its recent alerts
        self._seen: set[tuple[str, str]] = set()  # (host, rule_id) pairs seen in this run

    def features(self, alert: Alert) -> dict[str, Any]:
        """Feature dict of ``alert`` given the current context (does not change the context).

        Numbers are scaled to 0..1 so that the logistic-regression weights of all features
        can be compared directly in the report.
        """
        t = alert.ts.timestamp()
        # Earlier alerts of this host inside the window. The upper bound keeps the count
        # right even if an alert arrives slightly out of order.
        burst = sum(1 for s in self._recent.get(alert.host, ()) if t - BURST_WINDOW_S <= s <= t)
        # snoopy alerts carry the numeric uid; other decoders only the user name.
        user_is_root = alert.user == "root" or alert.extra.get("uid") == "0"
        feats: dict[str, Any] = {
            "rule_id": alert.rule_id,  # one-hot: "rule_id=5715"
            "rule_level": min(max(alert.rule_level, 0), MAX_RULE_LEVEL) / MAX_RULE_LEVEL,
            "rule_groups": sorted(set(alert.rule_groups)),  # multi-hot: "rule_groups=sshd"
            # No host identity on purpose (decision D19): with it, the model learned "ws-01 is
            # never attacked" from scenarios that never touched ws-01, and missed half of the
            # attack alerts of a held-out scenario that did (recall 0.54). An alert is judged by
            # what it says, not by which machine raised it; burst and novelty below are still
            # computed per host.
            "has_mitre": 1 if alert.mitre_ids else 0,
            "mitre": sorted(set(alert.mitre_ids)),  # multi-hot: "mitre=T1082"
            "user_is_root": 1 if user_is_root else 0,
            "has_command": 1 if alert.command else 0,
            "burst_60s": min(burst, BURST_CAP) / BURST_CAP,
            "novel_rule_on_host": 0 if (alert.host, alert.rule_id) in self._seen else 1,
            "tokens": alert_tokens(alert),  # hashed separately (see AlertVectorizer)
        }
        if alert.decoder:
            feats["decoder"] = alert.decoder  # one-hot: "decoder=snoopy"
        return feats

    def observe(self, alert: Alert) -> None:
        """Remember ``alert`` as context for the alerts that come after it."""
        t = alert.ts.timestamp()
        recent = self._recent.setdefault(alert.host, deque())
        recent.append(t)
        while recent and recent[0] < t - BURST_WINDOW_S:  # forget what left the window
            recent.popleft()
        self._seen.add((alert.host, alert.rule_id))

    def extract(self, alert: Alert) -> dict[str, Any]:
        """``features()`` then ``observe()``: what live triage and the training replay both do."""
        feats = self.features(alert)
        self.observe(alert)
        return feats


def run_features(alerts: list[Alert]) -> list[dict[str, Any]]:
    """Features of one run's alerts, computed exactly as live triage would compute them.

    The alerts are replayed in time order through a fresh ``FeatureExtractor``, so the
    burst and novelty context is the one the live pipeline would have had. The result
    is aligned with the input (``result[i]`` belongs to ``alerts[i]``).
    """
    extractor = FeatureExtractor()
    result: list[dict[str, Any]] = [{} for _ in alerts]
    # sorted() is stable: alerts with the same timestamp keep their file order.
    for i in sorted(range(len(alerts)), key=lambda i: alerts[i].ts):
        result[i] = extractor.extract(alerts[i])
    return result


def _named_part(feats: dict[str, Any]) -> dict[str, Any]:
    """Every feature except the hashed words."""
    return {k: v for k, v in feats.items() if k != "tokens"}


class AlertVectorizer(TransformerMixin, BaseEstimator):
    """Feature dicts -> one sparse matrix; the first step of the triage Pipeline.

    Named features go through a ``DictVectorizer`` (one column per value seen in
    training: "rule_id=5715", "host=db-01", ...; values first seen at test time are
    ignored). The words in ``tokens`` go through a ``FeatureHasher`` (a fixed number of
    columns, so a new word is simply hashed, never an error). The two parts are placed
    side by side.
    """

    def __init__(self, n_hash_features: int = N_HASH_FEATURES) -> None:
        self.n_hash_features = n_hash_features

    def fit(self, X: list[dict[str, Any]], y: Any = None) -> AlertVectorizer:
        self.dict_vectorizer_ = DictVectorizer().fit([_named_part(f) for f in X])
        self.hasher_ = FeatureHasher(
            n_features=self.n_hash_features, input_type="string", alternate_sign=False
        )
        # Remember which training words landed in which hashed column. Only used to give
        # the columns readable names in top_features(); it does not change any score.
        words = sorted({w for f in X for w in f.get("tokens", [])})
        by_column: dict[int, list[str]] = {}
        if words:
            columns = self.hasher_.transform([[w] for w in words]).indices  # one column per word
            for word, column in zip(words, columns):
                by_column.setdefault(int(column), []).append(word)
        self.hashed_words_ = {col: "|".join(ws) for col, ws in by_column.items()}
        return self

    def transform(self, X: list[dict[str, Any]]) -> sp.csr_matrix:
        named = self.dict_vectorizer_.transform([_named_part(f) for f in X])
        words = self.hasher_.transform([f.get("tokens", []) for f in X])
        return sp.hstack([named, words], format="csr")

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        """Column names: the named features ("rule_id=5715", "burst_60s", ...), then the
        hashed columns named by the training words in them ("cmd:whoami"; two words that
        share a column are joined with "|"; "hash#123" if no training word landed there)."""
        named = [str(n) for n in self.dict_vectorizer_.get_feature_names_out()]
        hashed = [self.hashed_words_.get(i, f"hash#{i}") for i in range(self.n_hash_features)]
        return np.asarray(named + hashed, dtype=object)
