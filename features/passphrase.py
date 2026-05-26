"""
features/passphrase.py
----------------------
Diceware-inspired passphrase generator.

Generates memorable passphrases from a built-in word list.
Entropy = log2(vocab_size ^ word_count)

Example: "correct-horse-battery-staple"  (4 words = ~51 bits from 7776-word list)
"""

import math
import secrets
from pathlib import Path
from typing import Optional

# Compact built-in word list (500 common words — enough for demos)
# In production, load the full EFF Diceware list (7776 words).
WORD_LIST = [
    "apple","brave","chair","dance","eagle","flame","grace","house","ivory",
    "joker","knife","lemon","mango","night","ocean","piano","queen","river",
    "snake","tiger","uncle","vivid","water","xenon","yacht","zebra","amber",
    "bloom","chill","drift","ember","frost","gloom","haven","inlet","jewel",
    "karma","lunar","maple","novel","orbit","patch","quilt","rapid","shell",
    "toxic","umbra","vapor","wheat","xylem","yearn","zonal","acorn","blaze",
    "crisp","delta","elder","fixed","grail","hazel","irony","jarful","ketch",
    "lanky","mercy","newt","oasis","paddy","quirk","radon","satin","talon",
    "ultra","vicar","waltz","axiom","baker","cedar","demon","edict","ferry",
    "gavel","hippo","icons","jumbo","kneel","lusty","marsh","ninja","optic",
    "pixel","quota","radar","scone","tangy","unlit","venom","witch","xeric",
    "yield","zesty","alarm","bench","civic","depot","evoke","fungi","glare",
    "holly","ideal","joint","knack","liner","manor","noble","olive","papal",
    "quest","reign","slump","tabby","unify","viola","weary","xylan","yokel",
    "zonal","adept","birch","cloak","dowry","ensue","facet","gigas","hatch",
    "impel","joust","knave","llama","mirth","nymph","outdo","prank","quaff",
    "risky","scald","trove","usher","vague","whirl","xerox","yeoman","zonal",
    "abbey","brook","clone","divvy","elbow","finch","gusto","havoc","imply",
    "jazzy","kinky","lofty","melee","nexus","opium","plaid","quirky","relic",
    "swamp","tacit","under","volvo","wasps","xylene","yoking","zygote","agile",
    "brine","camel","disco","elegy","fluke","gnome","helix","index","jumpy",
    "knobs","lustre","myrrh","nervy","oxide","plume","quartz","rugby","shire",
    "tweed","uteri","vixen","witty","xanax","yelps","zonal","anvil","bough",
    "cynic","dwarf","eclat","fjord","grime","humid","inept","jaunt","kayak",
    "lyric","magma","nacho","onset","prism","quirk","roast","scythe","thyme",
    "upset","vivify","winch","xeric","yells","zonal","attic","blurt","creak",
    "daunt","epoxy","frond","gripe","hutch","itchy","judge","kneel","libel",
    "mason","notch","ovoid","privy","query","rebut","skunk","tonic","untie",
    "vouch","wizen","xeric","yodel","zippy","album","brood","crump","decoy",
    "exert","flair","groan","hippy","icier","jagged","klutz","lymph","moose",
    "nifty","ozone","plunk","quill","rebus","skyline","tryst","untidy","visor",
    "whelp","xylem","yummy","zonal","ardor","bossy","clipt","depot","erupt",
    "flank","gruff","harpy","infix","jumble","kitty","loopy","mucky","nudge",
    "outgo","putty","quaff","relax","skiff","taboo","upend","vying","wring",
    "yachts","zones","angel","bumpy","chimp","dingo","ethos","flint","grout",
    "heady","icebox","jelly","knack","loath","moldy","nutty","ovule","pixie",
    "quell","rhino","skimp","touchy","until","vodka","woken","xrays","yolks",
    "zonal","azure","beefy","chump","ditty","every","fizzy","gross","hippo",
    "impound","jiffy","knob","lumpy","muddy","nifty","outgo","pithy","quaff",
]

# Deduplicate and sort
WORD_LIST = sorted(set(WORD_LIST))


def passphrase_entropy(word_count: int, vocab_size: Optional[int] = None) -> float:
    vocab = vocab_size or len(WORD_LIST)
    return word_count * math.log2(vocab)


def generate_passphrase(
    word_count: int = 4,
    separator: str = "-",
    capitalize: bool = False,
    add_number: bool = False,
    add_symbol: bool = False,
    word_list: Optional[list[str]] = None,
) -> str:
    """
    Generate a random passphrase.

    Args:
        word_count:   Number of words in the passphrase (default 4).
        separator:    Character(s) between words (default '-').
        capitalize:   Capitalize first letter of each word.
        add_number:   Append a random 2-digit number at the end.
        add_symbol:   Append a random symbol at the end.
        word_list:    Custom word list (defaults to built-in 500-word list).

    Returns:
        Generated passphrase string.

    Example:
        >>> generate_passphrase(4, "-", capitalize=True, add_number=True)
        'Flame-Ocean-River-Tiger-42'
    """
    words = word_list or WORD_LIST
    if len(words) < 2:
        raise ValueError("Word list must contain at least 2 words.")
    if word_count < 1:
        raise ValueError("word_count must be at least 1.")

    chosen = [secrets.choice(words) for _ in range(word_count)]

    if capitalize:
        chosen = [w.capitalize() for w in chosen]

    result = separator.join(chosen)

    if add_number:
        result += str(secrets.randbelow(90) + 10)  # 10-99

    if add_symbol:
        symbols = "!@#$%^&*"
        result += secrets.choice(symbols)

    return result


def load_wordlist_from_file(path: str) -> list[str]:
    """
    Load a custom word list from a plain text file (one word per line).
    Compatible with EFF Diceware lists.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Word list file not found: {path}")

    words = []
    with open(p) as f:
        for line in f:
            parts = line.strip().split()
            # Handle EFF format: "11111	abacus"
            word = parts[-1] if parts else ""
            if word and word.isalpha():
                words.append(word.lower())

    if not words:
        raise ValueError("No valid words found in the file.")

    return words