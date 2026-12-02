# pylint: disable=too-many-lines
from __future__ import annotations

import math
import os
import platform
import re
import sys
from dataclasses import dataclass, field
from typing import TextIO, cast

from appdirs import user_data_dir

ARCH: str = platform.machine()
SYSTEM: str = platform.system().lower()

# Default ignore list
ignore_directories: list[str] = [
    ".git",
    ".svn",
]
ignore_files: list[str] = [
    ".ds_store",
]
strings_allowlist: set[str] = {
    "()",
    "[]",
    "{}",
    " ",
    "&*",
    "(*",
    "$*",
    "!*",
    "*func",
    "*map",
    "Enabled",
    "crypto/",
    "readBase",
    "toFloat",
    "encoding/",
    "*tls",
    "*http",
    "*grpc",
    "protobuf:",
    "*runtime",
    "*x509",
    "*[",
    "*struct",
    "github.com",
    "vendor/",
    "golang.org",
    "gopkg.in",
    "*reflect",
    "*base64",
    "*pgtype",
    "*dsa",
    "*log",
    "*sql",
    "*json",
    "*yaml",
    "*xz",
    "*errors",
    "*flag",
    "*object",
    "*ssh",
    "*syntax",
    "*zip",
    "json:",
    "basic_string",
    "std::",
    "vector::",
    "coreclr_",
    "deps_resolver_",
    "deps_json_",
    "NativeExceptionHolder",
    "System.Runtime",
    "Microsoft-",
    "ProfilerEnum",
    "FastSerialization",
    "InlineDiscretionary",
    "src/libraries",
    "ECDHE-ECDSA-AES256-GCM",
    "setsockopt",
    ".jar",
}

# Method names containing common verbs that could be fuzzed
fuzzable_names: list[str] = [
    "create",
    "delete",
    "update",
    "insert",
    "upsert",
    "post",
    "put",
    "get",
    "index",
    "encrypt",
    "decrypt",
    "load",
    "import",
    "export",
    "encode",
    "decode",
    "obfuscate",
    "store",
    "fuzz",
    "route",
    "search",
    "find",
    "open",
    "send",
    "receive",
    "approve",
    "reject",
    "password",
    "lock",
    "find",
    "allocate",
    "peer",
    "block",
    "socket",
    "database",
    "remote",
    "api",
    "build",
    "transact",
    "engage",
    "quote",
    "unicode",
    "escape",
    "invoke",
    "execute",
    "process",
    "shell",
    "env",
    "valid",
    "saniti",
    "check",
    "audit",
    "follow",
    "link",
]
fuzzable_names += [
    "expect",
    "add",
    "report",
    "compare",
    "base",
    "close",
    "offer",
    "price",
    "approve",
    "increase",
    "become",
    "propose",
    "decline",
    "raise",
    "estimate",
    "call",
    "design",
    "acquire",
    "gain",
    "reach",
    "announce",
    "fill",
    "became",
    "include",
    "decid",
    "disclose",
    "agree",
    "fail",
    "complete",
    "raise",
    "trade",
    "continue",
    "include",
    "believe",
    "receive",
    "schedule",
    "indicate",
    "provide",
    "help",
    "need",
    "cause",
    "drop",
    "show",
    "order",
    "chang",
    "launch",
    "reduce",
    "plan",
    "want",
    "follow",
    "trade",
    "improve",
    "issu",
    "involve",
    "reject",
    "increase",
    "turn",
    "barr",
    "earn",
    "consent",
    "total",
    "acquire",
    "require",
    "prefer",
    "produce",
    "introduce",
    "consider",
    "suspend",
    "prove",
    "open",
    "close",
    "boost",
    "list",
    "prepare",
    "allow",
    "approve",
    "wrote",
    "reduce",
    "advance",
    "describe",
    "produce",
    "operate",
    "surge",
    "jump",
    "provide",
    "mature",
    "stop",
    "work",
    "introduce",
    "relate",
    "improve",
    "seem",
    "force",
    "leave",
    "believe",
    "develop",
    "decline",
    "expire",
    "invest",
    "settle",
    "change",
    "contribute",
    "elaborate",
    "refuse",
    "quote",
    "pass",
    "threaten",
    "cause",
    "violate",
    "soar",
    "eliminate",
    "create",
    "replace",
    "argue",
    "elect",
    "complete",
    "issue",
    "register",
    "pursue",
    "combine",
    "start",
    "cover",
    "eliminate",
    "plunge",
    "contain",
    "manag",
    "suggest",
    "appear",
    "discover",
    "oppose",
    "form",
    "limit",
    "force",
    "disgorge",
    "attribut",
    "studi",
    "resign",
    "settl",
    "retire",
    "move",
    "anticipat",
    "decide",
    "prompt",
    "maintain",
    "rang",
    "focus",
    "climb",
    "adjust",
    "award",
    "carri",
    "identif",
    "confirm",
    "match",
    "conclude",
    "sign",
    "adopt",
    "accept",
    "expand",
    "exercise",
    "finish",
    "finance",
    "charge",
    "realize",
    "remain",
    "express",
    "replace",
    "deliver",
    "dump",
    "import",
    "assume",
    "capture",
    "join",
    "releas",
    "lower",
    "exce",
    "determin",
    "locat",
    "appli",
    "complain",
    "trigger",
    "enter",
    "intend",
    "purchas",
    "blam",
    "learn",
    "renew",
    "view",
    "speculat",
    "choose",
    "respond",
    "encourage",
    "dismiss",
    "realiz",
    "serve",
    "associat",
    "slipp",
    "spark",
    "negotiate",
    "pleas",
    "divid",
    "financ",
    "execute",
    "discuss",
    "hir",
    "reflect",
    "determine",
    "market",
    "warn",
    "qualifi",
    "explain",
    "impose",
    "recognize",
    "indicate",
    "point",
    "collect",
    "benefit",
    "attach",
    "compete",
    "incurr",
    "remove",
    "share",
    "request",
    "permit",
    "remove",
    "revive",
    "predict",
    "couple",
    "play",
    "commit",
    "revive",
    "kill",
    "present",
    "deserve",
    "convict",
    "agree",
    "accommodate",
    "surrender",
    "restore",
    "restructur",
    "fear",
    "represent",
    "fund",
    "involve",
    "redeem",
    "resolve",
    "obtain",
    "employ",
    "promote",
    "impose",
    "insist",
    "contact",
    "print",
    "advertise",
    "damage",
    "exercis",
    "auction",
    "disappoint",
    "subordinat",
    "secure",
    "integrat",
    "perform",
    "stepp",
    "regulat",
    "trail",
    "occurr",
    "expell",
    "amount",
    "back",
    "regard",
    "conclude",
    "dominat",
    "push",
    "rumor",
    "respect",
    "specifi",
    "support",
    "abandon",
    "figure",
    "extend",
    "tender",
    "unveil",
    "expose",
    "industrializ",
    "regulate",
    "contract",
    "lift",
    "welcom",
    "squeez",
    "prolong",
    "record",
    "announce",
    "assert",
    "inch",
    "manufacture",
    "describe",
    "calculate",
    "favor",
    "train",
    "institut",
    "concern",
    "accelerat",
    "solve",
    "store",
    "assembl",
    "link",
    "advertis",
    "kick",
    "scrambl",
    "skyrocket",
    "target",
    "crippl",
    "stress",
    "manufactur",
    "provoke",
    "handle",
    "poll",
    "endors",
    "balk",
    "compensate",
    "terminate",
    "operate",
    "admit",
    "attract",
    "feature",
    "devote",
    "triple",
    "concentrat",
    "plead",
    "inspir",
    "defend",
    "treat",
    "violat",
    "enforce",
    "surfac",
    "concentrate",
    "suffer",
    "advis",
    "interview",
    "gauge",
    "measur",
    "hamper",
    "nominat",
    "assure",
    "merge",
    "achieve",
    "retain",
    "chair",
    "relegat",
    "mount",
    "Ask",
    "compil",
    "Guarante",
    "position",
    "lock",
    "roll",
    "drift",
    "Estimat",
    "persuade",
    "survive",
    "Found",
    "chastis",
    "handl",
    "press",
    "sweeten",
    "allocat",
    "criticiz",
    "place",
    "prais",
    "install",
    "weigh",
    "perceiv",
    "remark",
    "moderat",
    "stat",
    "rush",
    "surpris",
    "collaps",
    "licens",
    "disagree",
    "publiciz",
    "pressure",
    "drive",
    "omitt",
    "assum",
    "switch",
    "define",
    "sound",
    "invent",
    "absorb",
    "found",
    "observ",
    "desir",
    "sustain",
    "welcome",
    "load",
    "engag",
    "drove",
    "pegg",
    "compromise",
    "enact",
    "negotiate",
    "result",
    "prove",
    "examine",
    "connect",
    "subscribe",
    "organi",
    "diminish",
    "purchase",
    "answer",
    "orient",
    "control",
    "Post",
    "succeed",
    "rewrite",
    "nominate",
    "discharge",
    "entrust",
    "range",
    "attempt",
    "recover",
    "maximize",
    "engage",
    "obligat",
    "label",
    "refuse",
    "denounce",
    "seize",
    "halt",
    "transform",
    "contribute",
    "tolerate",
    "cool",
    "overcome",
    "caution",
    "claim",
    "discontinu",
    "select",
    "participate",
    "bolster",
    "devise",
    "doubt",
    "write",
    "exchange",
    "narrow",
    "strike",
    "diagnos",
    "classif",
    "outlaw",
    "ventilat",
    "slide",
    "track",
    "lengthen",
    "ensnarl",
    "oversee",
    "renovat",
    "accumulat",
    "underscore",
    "guarante",
    "shore",
    "evaluat",
    "clutter",
    "refile",
    "expedit",
    "disput",
    "refund",
    "scrapp",
    "complicate",
    "exist",
    "Regard",
    "halve",
    "store",
    "adapt",
    "achiev",
    "resume",
    "assist",
    "incorporat",
    "capp",
    "stake",
    "outpac",
    "burn",
    "clobber",
    "alarm",
    "fatten",
    "amend",
    "book",
    "watch",
    "number",
    "whistle",
    "perpetuate",
    "root",
    "publish",
    "abide",
    "ration",
    "host",
    "assign",
    "designat",
    "survey",
    "espouse",
    "strapp",
    "twinn",
    "authoriz",
    "paint",
    "accru",
    "swapp",
    "obsess",
    "Film",
    "jostle",
    "populat",
    "curl",
    "dream",
    "resonate",
    "glamorize",
    "collaborat",
    "enabl",
    "chopp",
    "celebrate",
    "scatter",
    "prosecute",
    "unleash",
    "Compare",
    "superimpos",
    "nurtur",
    "shake",
    "interrogat",
    "clean",
    "knitt",
    "assemble",
    "voice",
    "monopolize",
    "spott",
    "Confront",
    "underline",
    "prosecut",
    "enhanc",
    "depend",
    "inflat",
    "educat",
    "fad",
    "stabb",
    "resolv",
    "usher",
    "struggl",
    "distinguish",
    "prepare",
    "copi",
    "broke",
    "car",
    "crowd",
    "decri",
    "overus",
    "enrag",
    "expung",
    "crank",
    "touch",
    "replicat",
    "devis",
    "replicate",
    "discontinue",
    "recommend",
    "embroil",
    "defuse",
    "judg",
    "polariz",
    "discourage",
    "regenerate",
    "Rekindl",
    "averag",
    "protect",
    "prohibit",
    "initiat",
    "mail",
    "quipp",
    "advocate",
    "appoint",
    "exhibit",
    "empower",
    "manipulate",
    "specialize",
    "summon",
    "apologize",
    "emerge",
    "phase",
    "fabricate",
    "speculate",
    "buoy",
    "convinc",
    "erode",
    "trac",
    "recede",
    "flood",
    "bill",
    "alienat",
    "portray",
    "recycle",
    "service",
    "Develop",
    "confuse",
    "materialize",
    "convert",
    "equipp",
    "depress",
    "enclos",
    "single",
    "zoom",
    "command",
    "exhaust",
    "yield",
    "talk",
    "excit",
    "overpric",
    "expir",
    "postpon",
    "reschedul",
    "evaporat",
    "rebuff",
    "review",
    "clamp",
    "interest",
    "license",
    "patent",
    "stirr",
    "devot",
    "escalat",
    "clarifi",
    "cross",
    "penetrate",
    "guid",
    "milk",
    "generate",
    "double",
    "compet",
    "borrow",
    "computerize",
    "analyze",
    "cultivat",
    "tailor",
    "delete",
    "experience",
    "troubl",
    "institute",
    "reopen",
    "knock",
    "synchronize",
    "aggravat",
    "anger",
    "annoy",
    "attend",
    "evoke",
    "scrape",
    "state",
    "memorize",
    "muffl",
    "stare",
    "advance",
    "fill",
    "sack",
    "entitl",
    "dress",
    "decorat",
    "unsettl",
    "breathe",
    "tank",
    "escap",
    "declare",
    "measure",
    "infring",
    "establish",
    "lack",
    "spoke",
    "afflict",
    "harp",
    "seduce",
    "remind",
    "reprove",
    "deteriorat",
    "codifi",
    "pull",
    "acknowledge",
    "hop",
    "arriv",
    "discard",
    "click",
    "visit",
    "disapprove",
    "defin",
    "disciplin",
    "Reach",
    "rectifi",
    "screw",
    "block",
    "emigrate",
    "imagine",
    "tighten",
    "reap",
    "ascribe",
    "tout",
    "acced",
    "entice",
    "pick",
    "impress",
    "entic",
    "befuddl",
    "possess",
    "skipp",
    "graduat",
    "engineer",
    "inherit",
    "diversifi",
    "provok",
    "reallocate",
    "stripp",
    "reallocat",
    "broaden",
    "instruct",
    "draft",
    "waive",
    "bounce",
    "repair",
    "propose",
    "alter",
    "correct",
    "promis",
    "impli",
    "emphasiz",
    "predispose",
    "compos",
    "quote",
    "robb",
    "bother",
    "chose",
    "participat",
    "Choose",
    "depriv",
    "override",
    "impede",
    "impair",
    "dubb",
    "propagandize",
    "clipp",
    "transcribe",
    "happen",
    "disseminate",
    "preclude",
    "mention",
    "examine",
    "disagre",
    "prescribe",
    "assure",
    "react",
    "advocat",
    "convince",
    "exud",
    "Annualiz",
    "clash",
    "evolv",
    "enjoy",
    "recruit",
    "intimidate",
    "Provid",
    "predicat",
    "constru",
    "emasculate",
    "ensure",
    "wast",
    "disapprov",
    "invite",
    "ratifi",
    "characteriz",
    "excise",
    "sav",
    "mortgag",
    "reclaim",
    "parch",
    "profit",
    "curtail",
    "strengthen",
    "cushion",
    "materializ",
    "flirt",
    "fold",
    "brighten",
    "restor",
    "headlin",
    "hand",
    "beleaguer",
    "disclose",
    "approach",
    "screen",
    "miss",
    "preapprov",
    "test-drive",
    "retrac",
    "account",
    "vest",
    "heat",
    "exacerbat",
    "telephone",
    "wedd",
    "wait",
    "sneak",
    "head",
    "curb",
    "battle",
    "entrench",
    "facilitate",
    "stack",
    "constitute",
    "despise",
    "frighten",
    "manage",
    "juggle",
    "automat",
    "dislike",
    "spook",
    "orchestrat",
    "mint",
    "chase",
    "practic",
    "arise",
    "evolve",
    "implement",
    "decrease",
    "sacrifice",
    "Eliminate",
    "please",
    "advise",
    "grapple",
    "appropriat",
    "stifle",
    "notice",
    "document",
    "migrate",
    "color",
    "Fund",
    "Concern",
    "spurn",
    "overvalu",
    "recoup",
    "hunt",
    "promise",
    "breath",
    "enable",
    "combine",
    "insur",
    "look",
    "redistribute",
    "field",
    "concede",
    "endorse",
    "justifi",
    "structur",
    "downgrad",
    "generat",
    "arrang",
    "overstat",
    "circulat",
    "midsiz",
    "eclipse",
    "stretch",
    "debate",
    "assess",
    "revers",
    "chill",
    "insert",
    "outnumber",
    "surge",
    "direct",
    "stimulat",
    "tempt",
    "overdone",
    "waive",
    "notch",
    "search",
    "calculat",
    "tackle",
    "spackle",
    "dispos",
    "stay",
    "revis",
    "conduct",
    "rank",
    "blurr",
    "compare",
    "topp",
    "outdistanc",
    "relaunch",
    "repric",
    "guarantee",
    "hail",
    "despis",
    "subsidize",
    "appease",
    "co-found",
    "coordinate",
    "heighten",
    "nullifi",
    "puzzl",
    "challenge",
    "notifi",
    "clear",
    "delist",
    "explore",
    "emerg",
    "singl",
    "sagg",
    "grant",
    "confus",
    "complicat",
    "Continu",
    "ignor",
    "secede",
    "accrue",
    "term",
    "stemm",
    "magnifi",
    "reimburs",
    "arrive",
    "firm",
    "falter",
    "sense",
    "distribut",
    "experienc",
    "customiz",
    "deriv",
    "avert",
    "slat",
    "realestate",
    "reorganiz",
    "plagu",
    "bounc",
    "reaffirm",
    "demobilize",
    "brush",
    "sabotage",
    "assassinat",
    "avenge",
    "pledg",
    "defeat",
    "rigg",
    "subpoena",
    "plant",
    "explod",
    "centraliz",
    "fizzl",
    "restructure",
    "mitigate",
    "reserv",
    "batter",
    "induce",
    "investigate",
    "estimate",
    "question",
    "trimm",
    "detail",
    "travel",
    "plugg",
    "fashion",
    "arrest",
    "Absorb",
    "finaliz",
    "lease",
    "dash",
    "sputter",
    "harvest",
    "gyrate",
    "scrounge",
    "alleviate",
    "slow",
    "deplete",
    "relieve",
    "compress",
    "delay",
    "influence",
    "plummet",
    "exceed",
    "coat",
    "scuttle",
    "share",
]
secrets_regex: dict[str, list[re.Pattern[str]]] = {
    "artifactory": [
        re.compile(r'(?:\s|=|:|"|^)AKC[a-zA-Z0-9]{10,}'),
        re.compile(r'(?:\s|=|:|"|^)AP[\dABCDEF][a-zA-Z0-9]{8,}'),
    ],
    "aws": [
        re.compile(r"(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"),
        re.compile(r"""(?i)aws(.{0,20})?['"][0-9a-zA-Z/+]{40}['"]"""),
        re.compile(r"""amzn.mws.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"""),
        re.compile(r"da2-[a-z0-9]{26}"),
        re.compile(r"s3\.amazonaws\.com"),
        # Hostname detectors use label grammar — dot is only ever a literal
        # separator, never a member of a quantified class — plus a required
        # substring prefilter (see _REQUIRED_SUBSTRING) so a hostile
        # string of hostname characters fails in one linear scan instead
        # of quadratic backtracking across every start position.
        re.compile(r"ec2-(?:[0-9a-z_-]+\.)*[0-9a-z_-]+\.compute(-1)?\.amazonaws\.com"),
        re.compile(r"[0-9a-z-]+(?:\.[0-9a-z-]+)*\.elb\.[0-9a-z-]+\.amazonaws\.com"),
        re.compile(r"[0-9a-z-]+(?:\.[0-9a-z-]+)*\.rds\.amazonaws\.com"),
        re.compile(r"[0-9a-z-]+(?:\.[0-9a-z-]+)*\.cache\.amazonaws\.com"),
        re.compile(r"[0-9a-z-]+(?:\.[0-9a-z-]+)*\.s3-website[0-9a-z-]+(?:\.[0-9a-z-]+)*\.amazonaws\.com"),
        re.compile(r"[0-9a-z]+\.execute-api\.[0-9a-z_-]+(?:\.[0-9a-z_-]+)*\.amazonaws\.com"),
    ],
    "github": [re.compile(r"""(?i)github.{0,3}(token|api|key).{0,10}?([0-9a-zA-Z]{35,40})""")],
    "slack": [re.compile(r"""xox[baprs]-([0-9a-zA-Z]{10,48})?""")],
    "EC": [re.compile(r"""-----BEGIN EC PRIVATE KEY-----""")],
    "DSA": [re.compile(r"""-----BEGIN DSA PRIVATE KEY-----""")],
    "OPENSSH": [re.compile(r"""-----BEGIN OPENSSH PRIVATE KEY-----""")],
    "RSA": [re.compile(r"""-----BEGIN RSA PRIVATE KEY-----""")],
    "PGP": [re.compile(r"""-----BEGIN PGP PRIVATE KEY-----""")],
    "google": [
        re.compile(r"""AIza[0-9A-Za-z\-_]{35}"""),
        re.compile(r"""[sS][eE][cC][rR][eE][tT].*['"][0-9a-zA-Z]{32,45}['"]"""),
        re.compile(r"""[sS][eE][cC][rR][eE][tT].*['"][0-9a-zA-Z]{32,45}['"]"""),
        re.compile(r"""[0-9]+-[0-9A-Za-z_]{32}.apps.googleusercontent.com"""),
    ],
    "heroku": [
        re.compile(
            r"""(?i)heroku(.{0,20})?['"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['"]"""
        )
    ],
    "mailchimp": [
        re.compile(r"""(?i)(mailchimp|mc)(.{0,20})?['"][0-9a-f]{32}-us[0-9]{1,2}['"]""")
    ],
    "mailgun": [re.compile(r"""(?i)(mailgun|mg)(.{0,20})?['"][0-9a-z]{32}['"]""")],
    "slack_webhook": [
        re.compile(
            r"https://hooks.slack.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}"
        )
    ],
    "stripe": [re.compile(r"""(?i)stripe(.{0,20})?['"][s|k]k_live_[0-9a-zA-Z]{24}""")],
    "square": [
        re.compile(r"""sq0atp-[0-9A-Za-z\-_]{22}"""),
        re.compile(r"""sq0atp-[0-9A-Za-z\-_]{43}"""),
    ],
    "twilio": [re.compile(r"""(?i)twilio(.{0,20})?['"][0-9a-f]{32}['"]""")],
    "dynatrace": [re.compile(r"""dt0[a-zA-Z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}""")],
    "url": [
        re.compile(r"""(http(s)?|s3)://"""),
        re.compile(r"""[a-zA-Z]{3,10}://[^/\s:@]{3,20}:[^/\s:@]{3,20}@.{1,100}["'\s]"""),
        re.compile(r"(ftp|jdbc:mysql)://[-a-zA-Z0-9+&@#/%?=~_|!:,.;]*[-a-zA-Z0-9+&@#/%=~_|]"),
    ],
    "authorization": [
        re.compile(r"(authorization)\s*:\s*(bearer|token|basic)\s+[0-9a-z.\-_]{6,}"),
        re.compile(r"eyJ[A-Za-z0-9_/+-]*\.[A-Za-z0-9._/+-]*"),
    ],
    "email": [re.compile(r"(?<=mailto:)[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*")],
    "ip": [
        re.compile(
            r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9]).){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(:[0-9]+)?$"
        )
    ],
}

# A literal every match of the pattern must contain, used by check_secret as
# a linear prefilter: a hostile string of hostname/alphanumeric characters
# cannot force quadratic backtracking when the pattern is only run against
# strings that already contain its anchor literal. The wrapper carries the
# literal next to the compiled pattern (re.Pattern forbids attributes).
class _PrefilteredPattern:
    __slots__ = ("pattern", "required_substring")

    def __init__(self, pattern: re.Pattern[str], required_substring: str) -> None:
        self.pattern = pattern
        self.required_substring = required_substring

    def search(self, data: str):
        return self.pattern.search(data)


_REQUIRED_SUBSTRING: dict[tuple[str, int], str] = {
    ("aws", 5): "amazonaws.com",
    ("aws", 6): "amazonaws.com",
    ("aws", 7): "amazonaws.com",
    ("aws", 8): "amazonaws.com",
    ("aws", 9): "amazonaws.com",
    ("aws", 10): "amazonaws.com",
    ("email", 0): "mailto:",
}


def _attach_required_substrings() -> None:
    for (category, index), literal in _REQUIRED_SUBSTRING.items():
        patterns = secrets_regex.get(category)
        if patterns and index < len(patterns):
            patterns[index] = _PrefilteredPattern(patterns[index], literal)


_attach_required_substrings()

SYMBOL_DELIMITER = "~~"


def get_float_from_env(name: str, default: float) -> float:
    """
    Retrieves a value from an environment variable and converts it to a
    float. If the value cannot be converted to a float, it returns the
    default value provided.

    :param name:
    :param default:
    :return:
    """
    value = os.getenv(name.upper(), default)
    try:
        value = float(value)
    except (TypeError, ValueError):
        return default
    # nan and inf parse as floats but are no setting anyone means.
    return value if math.isfinite(value) else default


def get_int_from_env(name: str, default: int) -> int:
    """
    Retrieves a value from an environment variable and converts it to an
    integer. If the value cannot be converted to an integer, it returns the
    default value provided.

    :param name:
    :param default:
    """
    return int(get_float_from_env(name, default))


def get_limit_from_env(name: str, default: int) -> int:
    """
    Reads a work limit (a non-negative integer, 0 meaning no limit) from an
    environment variable. A value that is not a whole non-negative number is
    refused with a warning on stderr and the default is used, so a typo can
    neither switch a limit off nor stop blint from starting.

    :param name:
    :param default:
    """
    raw = os.getenv(name.upper())
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        value = -1
    if value < 0:
        sys.stderr.write(
            f"Ignoring {name.upper()}={raw!r}: expected a whole number of 0 or more; "
            f"using {default}.\n"
        )
        return default
    return value


# Work limits for --memory-safety, counted in instructions so that the same
# input is assessed or not assessed on every run. A function over the first
# limit is listed as not assessed with the reason budget-exhausted, and once
# the binary has used up the second every function after it is too. 0
# switches a limit off.
BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS = get_limit_from_env(
    "BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS", 20000
)
BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS = get_limit_from_env(
    "BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS", 2000000
)


@dataclass
class BlintOptions:
    """
    A data class representing the command-line options for the blint tool.

    Attributes:
        deep_mode (bool): Flag indicating whether to perform deep analysis.
        exports_prefix (list): Prefixes to determine exported symbols.
        fuzzy (bool): Flag indicating whether to perform fuzzy analysis.
        no_error (bool): Flag indicating whether to suppress error messages.
        no_reviews (bool): Flag indicating whether to perform symbol reviews.
        reports_dir (str): The path to the reports directory.
        sbom_mode (bool): Flag for the sbom sub-command.
        quiet_mode (bool): Flag to disable all logging and progress bars.
        db_mode (bool): Flag for the db sub-command.
        image_url (str): blintdb download url. Must be OCI compatible.
        src_dir_image (list): A list of source directories.
        sbom_output (str): The path to the output file.
        deep_mode (bool): Flag indicating whether to perform deep analysis.
        src_dir_boms (list): Directory containing pre-build and build sboms.
        use_blintdb (bool): Flag indicating whether or not to utilize blint-db
        wasm_sbom (bool): Flag indicating whether to emit SBOM components from
            Component Model interface packages found in wasm binaries.
        wasm_strings (bool): Flag indicating whether to extract strings from
            wasm files.
        wasm_call_graph (bool): Flag indicating whether to build the
            wasm_tools call graph for wasm files.
        memory_safety (bool): Run the memory-safety rules (implies disassemble).
        memory_safety_rules (str): ``default``, ``all`` or comma-separated rule ids.
        min_confidence (str): Lowest confidence a memory-safety finding needs
            to be reported: ``high``, ``medium`` or ``low``.
        sarif (bool): Write the checks, reviews and memory-safety findings as SARIF.
    """

    deep_mode: bool = False
    exports_prefix: list[str] = field(default_factory=list)
    fuzzy: bool = False
    no_error: bool = False
    no_reviews: bool = False
    reports_dir: str = ""
    sbom_mode: bool = False
    # CycloneDX spec version the SBOM declares (W6.1). "1.7" by default;
    # "1.6" remains selectable for consumers that have not caught up. blint
    # populates no 1.7-only field, so a 1.6-declared document is exactly the
    # 1.6 shape and validates against the official 1.6 schema.
    sbom_spec_version: str = "1.7"
    quiet_mode: bool = False
    db_mode: bool = False
    wasm_sbom: bool = False
    wasm_strings: bool = True
    wasm_call_graph: bool = True
    image_url: str | None = ""
    # None is the API's "no file requested" sentinel: in sbom mode no default
    # output path is filled in and nothing is written, where "" (the CLI
    # default) resolves to sbom-binary-postbuild.cdx.json under reports_dir.
    sbom_output: str | TextIO | None = ""
    sbom_output_dir: str = ""
    src_dir_boms: list[str] = field(default_factory=list)
    src_dir_image: list[str] = field(default_factory=list)
    stdout_mode: bool = False
    use_blintdb: bool = False
    disassemble: bool = False
    # Read the DWARF compile units into the metadata (--debug-info). Also
    # implied by --disassemble in default mode; never on without one of
    # the two, so existing output is unchanged by default.
    debug_info: bool = False
    # Directories searched for separate debug files (--debug-dir,
    # repeatable, after the binary's own directory). The BLINT_DEBUG_DIR
    # environment variable contributes the same way, os.pathsep-separated.
    debug_dirs: list[str] = field(default_factory=list)
    # Android native-library ABIs to analyze (--android-abi, repeatable).
    # Empty means every ABI the app ships.
    android_abis: list[str] = field(default_factory=list)
    # Number of parallel worker processes (--jobs N). 1 (the default)
    # keeps the sequential loop; the CLI resolves 0/auto to the CPU count.
    jobs: int = 1
    # Opt into the content-addressed parse cache (--cache). Off by
    # default: caching writes to the user's disk and trades correctness-on-
    # change for speed, so it is the caller's choice to make, not blint's.
    use_cache: bool = False
    render_mermaid_callgraph: bool = False
    export_callgraph_graphml: bool = False
    export_callgraph_gexf: bool = False
    callgraph_min_confidence: str = "low"
    custom_rules_dir: str | None = None
    sources: list[str] = field(default_factory=list)
    # Opt into Apple SDK .tbd attribution (--sdk-path). Off by default:
    # the path names an environment on the analyst's machine, and the SDK
    # describes what the SDK ships, not what the binary's runtime ships, so
    # using it is the caller's call. When set, Mach-O imports are attributed
    # and confirmed against the SDK's .tbd stubs under the `sdk_tbd`
    # attribution source; a path with no .tbd files is a hard error.
    sdk_path: str | None = None
    # Globs for directory and file entries the walks skip (--exclude,
    # repeatable), anchored at each scanned directory with cdxgen's
    # semantics; see blint.lib.exclude.
    exclude: list[str] = field(default_factory=list)
    # Opt into catalog-signature resolution (--catalog-dir). Off by default:
    # the path names a catalog tree (a copied CatRoot) the analyst supplies,
    # so using one is the caller's call. When set, PEs with no embedded
    # signature are looked up by authentihash and a match reports
    # code_signature.scope "catalog"; without it the block keeps
    # catalog_lookup "not_performed" and never claims "unsigned".
    catalog_dir: str | None = None
    # Memory-safety analysis (--memory-safety). It needs the disassembly, so
    # turning it on turns disassembly on. The rule selection and the budgets
    # have no effect without it.
    memory_safety: bool = False
    memory_safety_rules: str = "default"
    min_confidence: str = "medium"
    memory_safety_max_function_instructions: int = field(
        default_factory=lambda: BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS
    )
    memory_safety_max_binary_instructions: int = field(
        default_factory=lambda: BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS
    )
    # Write a SARIF 2.1.0 file with the checks, reviews and (with
    # --memory-safety) the memory-safety findings and coverage.
    sarif: bool = False

    def __post_init__(self) -> None:
        if self.memory_safety:
            self.disassemble = True
        if not self.src_dir_image and not (self.sbom_mode and self.src_dir_boms):
            self.sources = [os.getcwd()]
        if not self.reports_dir:
            self.reports_dir = os.getcwd()
        # In SBOM mode, deep analysis implies disassembly (function-hash lookup,
        # dex callgraph export, etc.). There is no separate --disassemble flag
        # for the sbom command - --deep is the single switch.
        if self.sbom_mode and self.deep_mode:
            self.disassemble = True
        if self.sbom_mode:
            if self.sbom_output is None:
                # API call with no output file: nothing to resolve and
                # nothing will be written (create_sbom skips None).
                pass
            elif self.stdout_mode:
                self.sbom_output = sys.stdout
            else:
                # stdout was handled above, so the remaining branches are str.
                sbom_output = cast(str, self.sbom_output)
                if not sbom_output:
                    sbom_output = os.path.join(self.reports_dir, "sbom-binary-postbuild.cdx.json")
                    self.sbom_output_dir = os.path.join(self.reports_dir)
                elif os.path.isdir(sbom_output):
                    self.sbom_output_dir = sbom_output
                    sbom_output = os.path.join(sbom_output, "sbom-binary-postbuild.cdx.json")
                else:
                    self.sbom_output_dir = os.path.dirname(sbom_output)
                self.sbom_output = sbom_output


# PII related symbols
PII_WORDS: tuple[str, ...] = (
    "FirstName",
    "LastName",
    "Phone",
    "Manager",
    "City",
    "Location",
    "Gender",
    "Country",
    "Email",
    "Town",
    "County",
    "PostCode",
    "ZipCode",
    "SSN",
    "MobilePhone",
    "Photo",
    "HomePhone",
    "Address",
    "Card",
    "PinCode",
    "OTP",
    "Calendar",
    "AgentStatus",
    "LastLoginTime",
    "BankAccount",
)

# Some symbols to look for in a first-stage payload
FIRST_STAGE_WORDS: tuple[str, ...] = (
    "System.ServiceProcess",
    "System.IO.Compression",
    "System.Reflection.Emit",
    "ICryptoTransform",
    "LoadAssembly",
    "GetEncodedData",
    "add_AssemblyResolve",
    "CreateDecryptor",
    "GetExecutingAssembly",
    "GetModules",
    "get_IsFamilyOrAssembly",
    "/proc/%d/cmdline",
    "/proc/%s/exe",
    "/proc/self/exe",
    "/proc/net/route",
    "/etc/resolv.conf",
    "/usr/lib/systemd/systemd",
    "/usr/compress/bin/",
    "/usr/libexec/openssh/sftp-server",
    "/usr/sbin/reboot",
    "/usr/bin/reboot",
    "/usr/sbin/shutdown",
    "/usr/bin/shutdown",
    "/usr/sbin/poweroff",
    "/usr/bin/poweroff",
    "/usr/sbin/halt",
    "/usr/bin/halt",
    "/proc/self/auxv",
    "/sys/kernel/mm/",
    "virtualboxemulunit",
    "virtualboximportunit",
    "virtualboxunit",
    "qvirtualboxglobalsunit",
    "Uvirtualboxdisasm",
    "loaderx86.dll",
    "ZwProtectVirtualMemory",
    "shlwapi.dll",
    "DeleteCriticalSection",
)

# Setting blintdb
BLINTDB_HOME: str = os.getenv("BLINTDB_HOME") or ""
if not BLINTDB_HOME:
    if os.getenv("RUNNER_TEMP"):
        BLINTDB_HOME = os.path.join(os.environ["RUNNER_TEMP"], "blintdb")
    else:
        BLINTDB_HOME = user_data_dir("blintdb")
os.makedirs(BLINTDB_HOME, exist_ok=True)

# Databases are always named blint.db; the major version they target is
# carried by the OCI image tag they were pulled from.
BLINTDB_LOC = os.path.join(BLINTDB_HOME, "blint.db")

BLINTDB_IMAGE_URL = os.getenv(
    "BLINTDB_IMAGE_URL",
    "ghcr.io/appthreat/blintdb-vcpkg-darwin-arm64:v4"
    if SYSTEM == "darwin"
    else "ghcr.io/appthreat/blintdb-vcpkg:v4",
)
# Only the listed spellings enable a refresh. The default was False, a bool,
# so every other value stayed the truthy string os.getenv returned and
# BLINTDB_REFRESH=no refreshed.
BLINTDB_REFRESH = os.getenv("BLINTDB_REFRESH", "") in ("true", "True", "1")

SYMBOLS_LOOKUP_BATCH_LEN = get_int_from_env("SYMBOLS_LOOKUP_BATCH_LEN", 32000)
MIN_MATCH_SCORE = get_int_from_env("MIN_MATCH_SCORE", 10)
BLINT_MAX_HEX_BYTES = max(0, get_int_from_env("BLINT_MAX_HEX_BYTES", 4096))
# wasm-tools caps strings and call-graph edges, but function instruction
# streams are unbounded and dominate wasm-report size for large modules.
BLINT_MAX_WASM_INSTRUCTIONS = max(0, get_int_from_env("BLINT_MAX_WASM_INSTRUCTIONS", 50000))


IMPLICIT_REGS_X86: dict[str, dict[str, set[str]]] = {
    "mul": {
        "read": {"ax", "eax", "rax"},
        "write": {"dx", "ax", "edx", "eax", "rdx", "rax"},
    },
    "imul": {
        "read": {"ax", "eax", "rax"},
        "write": {"dx", "ax", "edx", "eax", "rdx", "rax"},
    },  # For one-operand form
    "div": {
        "read": {"dx", "ax", "edx", "eax", "rdx", "rax"},
        "write": {"ax", "dx", "eax", "edx", "rax", "rdx"},
    },
    "idiv": {
        "read": {"dx", "ax", "edx", "eax", "rdx", "rax"},
        "write": {"ax", "dx", "eax", "edx", "rax", "rdx"},
    },
    "cbw": {"read": {"al"}, "write": {"ah"}},
    "cwde": {"read": {"ax"}, "write": {"eax"}},
    "cdqe": {"read": {"eax"}, "write": {"rax"}},
    "cwd": {"read": {"ax"}, "write": {"dx"}},
    "cdq": {"read": {"eax"}, "write": {"edx"}},
    "cqo": {"read": {"rax"}, "write": {"rdx"}},
    "movsb": {"read": {"rsi"}, "write": {"rdi"}},
    "movsw": {"read": {"rsi"}, "write": {"rdi"}},
    "movsd": {"read": {"rsi"}, "write": {"rdi"}},
    "movsq": {"read": {"rsi"}, "write": {"rdi"}},
    "stosb": {"write": {"rdi"}},
    "stosw": {"write": {"rdi"}},
    "stosd": {"write": {"rdi"}},
    "stosq": {"write": {"rdi"}},
    "scasb": {"read": {"rdi", "al"}},
    "scasw": {"read": {"rdi", "ax"}},
    "scasd": {"read": {"rdi", "eax"}},
    "scasq": {"read": {"rdi", "rax"}},
    "cmpsb": {"read": {"rsi", "rdi"}},
    "cmpsw": {"read": {"rsi", "rdi"}},
    "cmpsd": {"read": {"rsi", "rdi"}},
    "cmpsq": {"read": {"rsi", "rdi"}},
    "pusha": {"write": {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"}},
    "pushad": {"write": {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}},
    "popa": {"read": {"di", "si", "bp", "sp", "bx", "dx", "cx", "ax"}},
    "popad": {"read": {"edi", "esi", "ebp", "esp", "ebx", "edx", "ecx", "eax"}},
    "cpuid": {"read": {"eax"}, "write": {"eax", "ebx", "ecx", "edx"}},
    "syscall": {"read": {"rcx", "r11"}, "write": {"rcx", "r11"}},
    "sysenter": {
        "read": {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"},
        "write": set(),
    },
}

IMPLICIT_REGS_X64: dict[str, dict[str, set[str]]] = {
    "mul": {"read": {"rax"}, "write": {"rdx", "rax"}},
    "imul": {"read": {"rax"}, "write": {"rdx", "rax"}},
    "div": {"read": {"rdx", "rax"}, "write": {"rax", "rdx"}},
    "idiv": {"read": {"rdx", "rax"}, "write": {"rax", "rdx"}},
    "cdqe": {"read": {"eax"}, "write": {"rax"}},
    "cqo": {"read": {"rax"}, "write": {"rdx"}},
    "movsb": {"read": {"rsi"}, "write": {"rdi"}},
    "movsw": {"read": {"rsi"}, "write": {"rdi"}},
    "movsd": {"read": {"rsi"}, "write": {"rdi"}},
    "movsq": {"read": {"rsi"}, "write": {"rdi"}},
    "stosb": {"write": {"rdi"}},
    "stosw": {"write": {"rdi"}},
    "stosd": {"write": {"rdi"}},
    "stosq": {"write": {"rdi"}},
    "scasb": {"read": {"rdi", "al"}},
    "scasw": {"read": {"rdi", "ax"}},
    "scasd": {"read": {"rdi", "eax"}},
    "scasq": {"read": {"rdi", "rax"}},
    "cmpsb": {"read": {"rsi", "rdi"}},
    "cmpsw": {"read": {"rsi", "rdi"}},
    "cmpsd": {"read": {"rsi", "rdi"}},
    "cmpsq": {"read": {"rsi", "rdi"}},
    "cpuid": {"read": {"eax", "ecx"}, "write": {"eax", "ebx", "ecx", "edx"}},
    "syscall": {"read": {"rcx", "r11"}, "write": {"rcx", "r11"}},
}

IMPLICIT_REGS_ARM64: dict[str, dict[str, set[str]]] = {
    "bl": {"write": {"x30"}},
    "blr": {"write": {"x30"}},
    "ret": {"read": {"x30"}},
    "mrs": {"write": {"x0"}},
    "msr": {"read": {"x0"}},
    "svc": {"read": {"x0", "x1", "x2", "x3", "x4", "x5", "x8"}, "write": {"x0"}},
    "hvc": {"read": {"x0", "x1", "x2", "x3", "x4", "x5", "x8"}, "write": {"x0"}},
    "smc": {"read": {"x0", "x1", "x2", "x3", "x4", "x5", "x8"}, "write": {"x0"}},
    "brk": {"read": {"x0"}},
    "pacibsp": {"read": {"x30", "sp"}, "write": {"x30"}},
    "paciasp": {"read": {"x30", "sp"}, "write": {"x30"}},
    "autibsp": {"read": {"x30", "sp"}, "write": {"x30"}},
    "autiasp": {"read": {"x30", "sp"}, "write": {"x30"}},
    "pacibz": {"read": {"x30"}, "write": {"x30"}},
    "pacib1": {"read": {"x30", "x1"}, "write": {"x30"}},
    "paciaz": {"read": {"x30"}, "write": {"x30"}},
    "pacia1": {"read": {"x30", "x1"}, "write": {"x30"}},
    "autibz": {"read": {"x30"}, "write": {"x30"}},
    "autib1": {"read": {"x30", "x1"}, "write": {"x30"}},
    "autiaz": {"read": {"x30"}, "write": {"x30"}},
    "autia1": {"read": {"x30", "x1"}, "write": {"x30"}},
    "xpaci": {"read": {"x30"}, "write": {"x30"}},
    "xpacd": {"read": {"x30"}, "write": {"x30"}},
    "retaa": {"read": {"x30", "sp"}},
    "retab": {"read": {"x30", "sp"}},
}

# https://github.com/AsahiLinux/docs/blob/main/docs/hw/cpu/apple-instructions.md
APPLE_PROPRIETARY_INSTRUCTION_RANGES: dict[str, tuple[int, int]] = {
    "AMX": (0x00201000, 0x002012DF),
    "WKDM": (0x00200800, 0x00200CFF),
    "GuardedMode": (0x00201400, 0x00201420),
    "AddressTranslation": (0x00201440, 0x00201440),
    "SyncBarrier": (0x00201460, 0x00201463),
}

APPLE_PROPRIETARY_SREGS: dict[str, set[str]] = {
    "GXF_CONTROL": {
        "S3_6_C15_C1_2",
        "S3_6_C15_C8_1",
    },
    "SPRR_CONTROL": {
        "S3_6_C15_C1_0",
        "S3_6_C15_C1_5",
        "S3_6_C15_C1_6",
    },
    "PAC_KEYS": {
        "S3_4_C15_C1_0",
        "S3_4_C15_C1_1",
    },
    "JIT_HARDENING": {
        "S3_4_C15_C2_6",
        "S3_4_C15_C2_7",
    },
    "PERF_COUNTERS": {
        "S3_1_C15_C0_0",
        "S3_1_C15_C1_0",
        "S3_1_C15_C2_0",
        "S3_1_C15_C3_0",
        "S3_1_C15_C4_0",
        "S3_1_C15_C5_0",
        "S3_1_C15_C6_0",
        "S3_1_C15_C13_0",
        "S3_2_C15_C0_0",
        "S3_2_C15_C1_0",
        "S3_2_C15_C2_0",
        "S3_2_C15_C3_0",
        "S3_2_C15_C4_0",
        "S3_2_C15_C5_0",
        "S3_2_C15_C6_0",
        "S3_2_C15_C7_0",
        "S3_2_C15_C9_0",
        "S3_2_C15_C10_0",
    },
    "IPI_CONTROL": {
        "S3_5_C15_C1_1",
        "S3_5_C15_C3_1",
    },
    "VIRTUALIZATION": {
        "S3_5_C15_C1_2",
        "S3_5_C15_C1_3",
    },
}

MIPS_GPR: set[str] = {f"${i}" for i in range(32)}
MIPS_ABI_REGS: set[str] = {
    "$zero",
    "$at",
    "$v0",
    "$v1",
    "$a0",
    "$a1",
    "$a2",
    "$a3",
    "$t0",
    "$t1",
    "$t2",
    "$t3",
    "$t4",
    "$t5",
    "$t6",
    "$t7",
    "$s0",
    "$s1",
    "$s2",
    "$s3",
    "$s4",
    "$s5",
    "$s6",
    "$s7",
    "$t8",
    "$t9",
    "$k0",
    "$k1",
    "$gp",
    "$sp",
    "$fp",
    "$ra",
}
MIPS_SPECIAL_REGS: set[str] = {"lo", "hi", "pc"}

ALL_REGS_MIPS: set[str] = MIPS_GPR | MIPS_ABI_REGS | MIPS_SPECIAL_REGS
SORTED_ALL_REGS_MIPS: list[str] = sorted(ALL_REGS_MIPS, key=len, reverse=True)
IMPLICIT_REGS_MIPS: dict[str, dict[str, set[str]]] = {
    "jal": {"write": {"$ra"}},
    "jalr": {"write": {"$ra"}},
    "jr": {"read": {"$ra"}},
    "syscall": {"read": {"$v0", "$a0", "$a1", "$a2", "$a3"}, "write": {"$v0", "$v1"}},
    "mult": {"write": {"hi", "lo"}},
    "multu": {"write": {"hi", "lo"}},
    "div": {"write": {"hi", "lo"}},
    "divu": {"write": {"hi", "lo"}},
    "mfhi": {"read": {"hi"}},
    "mflo": {"read": {"lo"}},
    "mthi": {"write": {"hi"}},
    "mtlo": {"write": {"lo"}},
}
MIPS_ARITH_LOGIC_3_OP: set[str] = {
    "add",
    "addu",
    "sub",
    "subu",
    "and",
    "or",
    "xor",
    "nor",
    "slt",
    "sltu",
}
MIPS_ARITH_LOGIC_2_OP_IMM: set[str] = {"addi", "addiu", "andi", "ori", "xori", "slti", "sltiu"}
MIPS_SHIFT_3_OP: set[str] = {"sllv", "srlv", "srav"}
MIPS_SHIFT_2_OP_IMM: set[str] = {"sll", "srl", "sra"}
MIPS_LOAD_STORE: set[str] = {
    "lb",
    "lbu",
    "lh",
    "lhu",
    "lw",
    "lwl",
    "lwr",
    "sb",
    "sh",
    "sw",
    "swl",
    "swr",
}
MIPS_MOVE: set[str] = {"move"}
MIPS_BRANCH_2_OP: set[str] = {"beq", "bne", "bgez", "bgtz", "blez", "bltz"}
MIPS_MULT_DIV: set[str] = {"mult", "multu", "div", "divu"}
MIPS_CALL_INST: set[str] = {"jal", "bal"}
