from concurrent.futures import ThreadPoolExecutor, Future
from io import StringIO
import os
import time
import socket
import subprocess
import sys
from threading import Thread, Event, Lock

APP_VERSION = "1.2.1"

PREFIX = "quiver"

USE_DEFAULT_INPUT = False
NO_ENCRYPTION_CACHE = False

ROUTER = "192.168.0.1"
PASSWORD = ""
DEFAULT_KEY = ""
DEFAULT_TABLE = ""

CONNECTION_TIMEOUT = 5
CONNECTION_ATTEMPTS = 3

STATUS_REFRESH_INTERVAL = 2

CONNECTION_TYPES = ["wired", "2.4GHz", "2.4GHz guest", "5GHz", "5GHz guest"]
LOG_LEVELS = ["EXCEPT", "ERROR", "WARNING", "INFO", "DEBUG"]
LINK_CODES = {
  0: "connected",
  1: "manually disconnected",
  2: "unknown error",
  3: "access denied by ISP",
  4: "cable unplugged",
  5: "ISP not responding",
  6: "ISP server down",
  7: "option unsupported",
  8: "wrong credentials",
  9: "auth method unsupported",
  10: "IP conflict",
  11: "no IPv4 address",
  12: "router advertisement changed",
  13: "poor network quality"
}
LINK_TYPES = {
  0: "DHCP",
  1: "Static IP",
  2: "PPPoE",
  3: "L2TP",
  4: "PPTP",
  5: "DS-Lite",
  6: "V6Plus"
}

IP66_DB = "ip66*.mmdb"
OUI_DB = "oui*.csv"

OUI_LOOKUP = {}

def get_dir():
  return os.path.dirname(os.path.abspath(__file__))

_B64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_DLT = bytearray(b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x3e\x00\x00\x00\x3f\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x00\x00\x00\x00\x00\x00\x1a\x1b\x1c\x1d\x1e\x1f\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\x30\x31\x32\x33\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')

def b64encode(data, raw=False):
  n = len(data)
  r = n % 3

  end = n - r
  out_size = (n // 3) * 4
  if raw:
    out_size += (r + 1 if r else 0)
  else:
    out_size += (4 if r else 0)
  out = bytearray(out_size)

  j = 0
  i = 0
  while i < end:
    v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]

    out[j] = _B64_ALPHABET[v >> 18]
    out[j + 1] = _B64_ALPHABET[(v >> 12) & 63]
    out[j + 2] = _B64_ALPHABET[(v >> 6) & 63]
    out[j + 3] = _B64_ALPHABET[v & 63]

    i += 3
    j += 4

  if r == 1:
    a = data[i]

    out[j] = _B64_ALPHABET[a >> 2]
    out[j + 1] = _B64_ALPHABET[(a & 3) << 4]

    if not raw:
      out[j + 2] = 61
      out[j + 3] = 61
  elif r == 2:
    a = data[i]
    b = data[i + 1]

    out[j] = _B64_ALPHABET[a >> 2]
    out[j + 1] = _B64_ALPHABET[((a & 3) << 4) | (b >> 4)]
    out[j + 2] = _B64_ALPHABET[(b & 15) << 2]

    if not raw:
      out[j + 3] = 61

  return bytes(out)

def b64decode(data):
  if isinstance(data, str):
    data = data.encode("ASCII")

  n = len(data)

  pad = 0
  if n and data[n - 1] == 61:
    pad = 1

    if n > 1 and data[n - 2] == 61:
      pad = 2

  src = n - pad
  full = src // 4
  left = src % 4

  out = bytearray(full * 3 + max(left - 1, 0))
  end = full * 4

  i = 0
  j = 0
  while i < end:
    a = _B64_DLT[data[i]]
    b = _B64_DLT[data[i + 1]]
    c = _B64_DLT[data[i + 2]]
    d = _B64_DLT[data[i + 3]]

    out[j] = (a << 2) | (b >> 4)
    out[j + 1] = ((b & 15) << 4) | (c >> 2)
    out[j + 2] = ((c & 3) << 6) | d

    i += 4
    j += 3

  if left == 2:
    a = _B64_DLT[data[i]]
    b = _B64_DLT[data[i + 1]]

    out[j] = (a << 2) | (b >> 4)
  elif left == 3:
    a = _B64_DLT[data[i]]
    b = _B64_DLT[data[i + 1]]
    c = _B64_DLT[data[i + 2]]

    out[j] = (a << 2) | (b >> 4)
    out[j + 1] = ((b & 15) << 4) | (c >> 2)

  return bytes(out)

def unpack(fmt, buf, offset=0):
  def to_float(bits, double=False):
    if double:
      sign = (bits >> 63) & 1
      exp = (bits >> 52) & 0x7FF
      frac = bits & 0xFFFFFFFFFFFFF

      if exp == 0x7FF:
        if sign:
          return float('-inf')
        else:
          return float('inf') if frac == 0 else float('nan')

      if exp == 0:
        return (-1)**sign * 2**(-1022) * (frac / 2**52)

      return (-1)**sign * 2**(exp - 1023) * (1 + frac / 2**52)
    else:
      sign = (bits >> 31) & 1
      exp = (bits >> 23) & 0xFF
      frac = bits & 0x7FFFFF

      if exp == 0xFF:
        if sign:
          return float('-inf')
        else:
          return float('inf') if frac == 0 else float('nan')

      if exp == 0:
        return (-1)**sign * 2**(-126) * (frac / 2**23)

      return (-1)**sign * 2**(exp - 127) * (1 + frac / 2**23)

  if fmt == "!I":
    return (buf[offset] << 24) | (buf[offset+1] << 16) | (buf[offset+2] << 8) | buf[offset+3]
  elif fmt == "!H":
    return (buf[offset] << 8) | buf[offset+1]
  elif fmt == "!d":
    return to_float(int.from_bytes(buf[offset:offset+8], "big"), double=True)
  elif fmt == "!f":
    return to_float(int.from_bytes(buf[offset:offset+4], "big"), double=False)
  else:
    raise ValueError(f"Unsupported format: {fmt}")
def pack(fmt, value):
  if fmt == "!I":
    return value.to_bytes(4, "big")
  elif fmt == "!H":
    return value.to_bytes(2, "big")
  else:
    raise ValueError(f"Unsupported format: {fmt}")

def parse_toml(text):
  raw = text.encode("UTF-8")
  buf = memoryview(raw)
  length = len(buf)
  p = 0

  BARE = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
  ESC = {ord("b"): b"\b", ord("t"): b"\t", ord("n"): b"\n", ord("f"): b"\f", ord("r"): b"\r", ord("\""): b"\"", ord("\\"): b"\\"}
  DIGITS = set(b"0123456789_")
  HEX = set(b"0123456789abcdefABCDEF_")
  WS = {0x20, 0x09}

  def skip_whitespace():
    nonlocal p

    while p < length and buf[p] in WS:
      p += 1

  def skip_line():
    nonlocal p

    skip_whitespace()

    if p < length and buf[p] == 0x23:
      while p < length and buf[p] not in (0x0A, 0x0D):
        p += 1

    if p < length and buf[p] in (0x0A, 0x0D):
      p += 1

  def skip_empty():
    nonlocal p

    while True:
      skip_whitespace()

      if p < length and buf[p] == 0x23:
        while p < length and buf[p] not in (0x0A, 0x0D):
          p += 1

      if p < length and buf[p] in (0x0A, 0x0D):
        p += 1
      else:
        break

  def parse_basic_str():
    nonlocal p

    parts = []
    while buf[p] != 0x22:
      if p >= length:
        raise ValueError("Unterminated string")

      if buf[p] == 0x5C:
        p += 1
        c = buf[p]

        if c in ESC:
          parts.append(ESC[c])
          p += 1
        elif c == 0x75:
          p += 1
          parts.append(chr(int(raw[p:p+4], 16)).encode("UTF-8"))
          p += 4
        elif c == 0x55:
          p += 1
          parts.append(chr(int(raw[p:p+8], 16)).encode("UTF-8"))
          p += 8
        else:
          raise ValueError(f"Bad escape \\{chr(c)}")
      else:
        start = p

        while p < length and buf[p] != 0x22 and buf[p] != 0x5C:
          p += 1

        parts.append(bytes(buf[start:p]))

    p += 1

    return b"".join(parts).decode("UTF-8")

  def parse_literal_str():
    nonlocal p

    start = p

    while buf[p] != 0x27:
      if p >= length:
        raise ValueError("Unterminated literal string")

      p += 1

    result = bytes(buf[start:p]).decode("UTF-8")

    p += 1

    return result

  def parse_key():
    nonlocal p

    if buf[p] == 0x22:
      p += 1

      return parse_basic_str()

    if buf[p] == 0x27:
      p += 1

      return parse_literal_str()

    start = p

    while p < length and buf[p] in BARE:
      p += 1

    if p == start:
      raise ValueError(f"Expected key at pos {p}")
    return bytes(buf[start:p]).decode("ASCII")

  def parse_number():
    nonlocal p

    start = p

    if buf[p] in (0x2B, 0x2D):
      p += 1

    if buf[p] == 0x30 and p + 1 < length and buf[p+1] in (0x78, 0x58, 0x6F, 0x4F, 0x62, 0x42):
      bc = buf[p+1]
      p += 2
      ns = p

      while p < length and buf[p] in HEX:
        p += 1

      base = {0x78:16, 0x58:16, 0x6F:8, 0x4F:8, 0x62:2, 0x42:2}[bc]

      return int(bytes(buf[start:p]).decode("UTF-8").replace("_", ""), base)

    while p < length and buf[p] in DIGITS:
      p += 1

    is_float = False

    if p < length and buf[p] == 0x2E and p+1 < length and buf[p+1] in DIGITS:
      is_float = True

      p += 1

      while p < length and buf[p] in DIGITS:
        p += 1

    val = bytes(buf[start:p]).decode("UTF-8").replace("_", "")

    return float(val) if is_float else int(val)

  def parse_value():
    nonlocal p

    skip_whitespace()

    if buf[p] == 0x22:
      p += 1

      return parse_basic_str()

    if buf[p] == 0x27:
      p += 1

      return parse_literal_str()

    if raw[p:p+4] == b"true":
      p += 4

      return True

    if raw[p:p+5] == b"false":
      p += 5

      return False

    return parse_number()

  result = {}
  current = result

  skip_empty()

  while p < length:
    if buf[p] == 0x5B:
      p += 1

      skip_whitespace()

      name = parse_key()

      skip_whitespace()

      if buf[p] != 0x5D:
        raise ValueError(f"Expected ']' at pos {p}")

      p += 1

      if name not in result:
        result[name] = {}

      current = result[name]
    else:
      key = parse_key()

      skip_whitespace()

      if buf[p] != 0x3D:
        raise ValueError(f"Expected '=' at pos {p}")

      p += 1

      current[key] = parse_value()

    skip_line()

    skip_empty()

  return result

def env_int(name, default):
  val = os.environ.get(name)
  if val is None:
    return default

  try:
    return int(val.strip())
  except ValueError:
    return val

def load_config():
  global ROUTER, PASSWORD, USE_DEFAULT_INPUT, NO_ENCRYPTION_CACHE, CONNECTION_TIMEOUT, CONNECTION_ATTEMPTS

  conf_path = os.path.join(get_dir(), "quiver.config")
  conf_parsed = False

  try:
    with open(conf_path, "r") as f:
      try:
        conf = parse_toml(f.read())
      except Exception as e:
        print(f"\nFailed to load config: {str(e)}")

        raise e

      router = conf.get("router", {})
      ROUTER = router.get("ip", ROUTER)
      PASSWORD = router.get("password", PASSWORD)

      system = conf.get("system", {})
      USE_DEFAULT_INPUT = system.get("default_input", USE_DEFAULT_INPUT)
      NO_ENCRYPTION_CACHE = system.get("no_encryption_cache", NO_ENCRYPTION_CACHE)

      connection = conf.get("connection", {})
      CONNECTION_TIMEOUT = connection.get("connection_timeout", CONNECTION_TIMEOUT)
      CONNECTION_ATTEMPTS = connection.get("connection_attempts", CONNECTION_ATTEMPTS)

      conf_parsed = True
  except FileNotFoundError:
    print("\nConfig is not found")
  except:
    raise

  if not conf_parsed:
    ROUTER = os.environ.get(f"{PREFIX.upper()}_IP", ROUTER)
    PASSWORD = os.environ.get(f"{PREFIX.upper()}_PASSWORD", PASSWORD)

    USE_DEFAULT_INPUT = env_int(f"{PREFIX.upper()}_DEFAULT_INPUT", USE_DEFAULT_INPUT)
    if USE_DEFAULT_INPUT in [0, 1]:
      USE_DEFAULT_INPUT = bool(USE_DEFAULT_INPUT)

    NO_ENCRYPTION_CACHE = env_int(f"{PREFIX.upper()}_NO_ENCRYPTION_CACHE", NO_ENCRYPTION_CACHE)
    if NO_ENCRYPTION_CACHE in [0, 1]:
      NO_ENCRYPTION_CACHE = bool(NO_ENCRYPTION_CACHE)

    CONNECTION_TIMEOUT = env_int(f"{PREFIX.upper()}_CONNECTION_TIMEOUT", CONNECTION_TIMEOUT)
    CONNECTION_ATTEMPTS = env_int(f"{PREFIX.upper()}_CONNECTION_ATTEMPTS", CONNECTION_ATTEMPTS)

  try:
    validate_config()
  except Exception as e:
    print(f"\nFailed to validate config: {str(e)}")

    raise e

  # fix some global vars
  ROUTER = f"http://{ROUTER}"

def get_globals(condition=None):
  return [val for key, val in globals().items() if condition and condition(key)]

def validate_config():
  if not isinstance(ROUTER, str):
    raise ValueError("IP is not string")

  if not isinstance(PASSWORD, str):
    raise ValueError("PASSWORD is not string")

  if not isinstance(USE_DEFAULT_INPUT, bool):
    raise ValueError("DEFAULT_INPUT is not bool")

  if not isinstance(NO_ENCRYPTION_CACHE, bool):
    raise ValueError("NO_ENCRYPTION_CACHE is not bool")

  if not isinstance(CONNECTION_TIMEOUT, int):
    raise ValueError("CONNECTION_TIMEOUT is not integer")
  else:
    if CONNECTION_TIMEOUT < 1:
      raise ValueError("CONNECTION_TIMEOUT is negative")

  if not isinstance(CONNECTION_ATTEMPTS, int):
    raise ValueError("CONNECTION_ATTEMPTS is not integer")
  else:
    if CONNECTION_ATTEMPTS < 1:
      raise ValueError("CONNECTION_ATTEMPTS is negative")

def terminal_width():
  try:
    w = os.get_terminal_size().columns
    w/1
  except:
    w = 80 # classic default

  return w

def print_divider():
  print("═" * terminal_width())

def is_termux():
  return "com.termux" in os.environ.get("PREFIX", "")

def is_macos():
  return sys.platform == "darwin"

def is_windows():
  return "win" in sys.platform

def supports_256_colors():
  if "256color" in os.environ.get("TERM", "").lower():
    return True

  if os.environ.get("COLORTERM", "").lower() in ["truecolor", "24bit"]:
    return True

  return False

def is_tty():
  if os.environ.get("NO_COLOR"):
    return False

  if os.environ.get("FORCE_COLOR"):
    return True

  if os.environ.get("CLICOLOR") or os.environ.get("CLICOLOR_FORCE"):
    return True

  try:
    if not sys.stdout.isatty():
      return False
  except ValueError:
    return False

  if os.environ.get("TERM", "").lower() in ("dumb", ""):
    return False

  if os.environ.get("INSIDE_EMACS"):
    return False

  if os.environ.get("COLORTERM"):
    return True

  if os.environ.get("WT_SESSION"):
    return True

  if os.environ.get("ANSICON"):
    return True

  if os.environ.get("TERM_PROGRAM") in ["vscode", "iTerm.app", "Apple_Terminal", "Hyper", "WezTerm"]:
    return True

  return True

# hack to shadow built-in input fun
def input(prompt="", end_char=None, allowed=None):
  if USE_DEFAULT_INPUT:
    import builtins

    try:
      if not is_termux():
        raise Exception

      # termux-specific fix

      import select

      print(prompt, end="", flush=True)

      buf = ""
      while True:
        rlist, _, _ = select.select([sys.stdin], [], [], 0.5)
        if rlist:
          buf = sys.stdin.readline()
          buf = buf.rstrip("\n\t\r")

          return buf
    except KeyboardInterrupt:
      # flush terminal output
      print()

      raise
    except Exception:
      return builtins.input(prompt)

  print(prompt, end="", flush=True)

  buf = ""

  while True:
    if sys.platform in ("win32", "cygwin"):
      # inspired by
      # https://github.com/magmax/python-readchar/blob/master/readchar/_win_read.py

      import msvcrt

      ch = msvcrt.getwch()

      if ch in "\x00\xe0":
        chr = msvcrt.getwch()
        ch = "\x00" + chr

        if "\uD800" <= ch <= "\uDFFF":
          chr = msvcrt.getwch()
          ch += chr

          ch = ch.encode("UTF-16", errors="surrogatepass").decode("UTF-16")
    else:
      # inspired by
      # https://github.com/magmax/python-readchar/blob/master/readchar/_posix_read.py

      import tty, termios

      fd = sys.stdin.fileno()
      old_settings = termios.tcgetattr(fd)
      term = termios.tcgetattr(fd)
      try:
        term[3] &= ~(termios.ICANON | termios.ECHO | termios.IGNBRK | termios.BRKINT)
        termios.tcsetattr(fd, termios.TCSAFLUSH, term)

        ch = sys.stdin.read(1)

        if ch == "\x1B":
          chr = sys.stdin.read(1)
          ch += chr

          if chr in "\x4F\x5B":
            chr = sys.stdin.read(1)
            ch += chr

            if chr in "\x31\x32\x33\x35\x36":
              chr = sys.stdin.read(1)
              ch += chr

              if chr in "\x30\x31\x33\x34\x35\x37\x38\x39":
                chr = sys.stdin.read(1)
                ch += chr
      except:
        ch = ""
      finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    if ch in "\x03": # CTRL+C
      # flush terminal output
      print("^C")

      raise KeyboardInterrupt

    if not end_char or ch != end_char:
      # apparently, x08 is "official" code
      # but terminals usually just send x7f (DEL)
      if ch in ("\x08", "\x7f"):
        if buf:
          print("\b \b", end="", flush=True)

          buf = buf[:-1]

        continue
      else:
        # filter out escape sequences and other garbage
        if not ch.isprintable():
          if ch.startswith("\x1b"):
            continue
          else:
            ch = ""

        # print char to
        # replicate built-in input's behaviour
        print(ch, end="", flush=True)

        buf += ch

    if not end_char or ch == end_char:
      break

    if allowed and ch not in allowed:
      buf = ch

      break

  # flushing terminal output
  print()

  return buf

def su_encrypt(plaintext, key=None, table=None):
  key = key or DEFAULT_KEY
  table = table or DEFAULT_TABLE

  r = []
  for i in range(max(len(plaintext), len(key))):
    p = ord(plaintext[i]) if i < len(plaintext) else 187
    c = ord(key[i]) if i < len(key) else 187

    r.append(table[(p ^ c) % len(table)])

  return "".join(r)

def url_encode(s, safe="/"):
  out = []
  safe_set = set(safe.encode("UTF-8"))

  for b in s.encode("UTF-8"):
    if (0x41 <= b <= 0x5a or 0x61 <= b <= 0x7a or 0x30 <= b <= 0x39 or b in (0x5f, 0x2e, 0x2d, 0x7e) or b in safe_set):
      out.append(chr(b))
    else:
      out.append(f"%{b:02X}")

  return "".join(out)

def url_decode(s):
  parts = s.split("%")
  raw = [parts[0].encode("UTF-8")]

  for p in parts[1:]:
    if len(p) >= 2:
      try:
        raw.append(bytes([int(p[:2], 16)]))
        raw.append(p[2:].encode("UTF-8"))

        continue
      except ValueError:
        pass

    raw.append(b"%")
    raw.append(p.encode("UTF-8"))

  return b"".join(raw).decode("UTF-8")

def js_encode(s):
  return url_encode(s, safe="-_.!~*'()")

_RSA_ZERO_TABLE = bytes.maketrans(b"", b"")
_RSA_ZERO_DELETE = bytes([0])

def rsa_encrypt(text, n_hex, e_hex):
  n, e = int(n_hex, 16), int(e_hex, 16)
  klen = (n.bit_length() + 7) // 8
  msg = text.encode("UTF-8")

  ps_len = klen - len(msg) - 3

  ps = bytearray()
  while len(ps) < ps_len:
    chunk = os.urandom(ps_len - len(ps) + 16)

    ps.extend(chunk.translate(_RSA_ZERO_TABLE, _RSA_ZERO_DELETE))
  ps = bytes(ps[:ps_len])

  m = int.from_bytes(b"\x00\x02" + ps + b"\x00" + msg, "big")
  return format(pow(m, e, n), f"0{klen * 2}x")

# AES (11) pre-computed tables

_AES_SB = [
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]

_AES_SI = [
  0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
  0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
  0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
  0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
  0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
  0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
  0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
  0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
  0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
  0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
  0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
  0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
  0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
  0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
  0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
  0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
]

_AES_RC = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]

_AES_T0 = [
  0xc66363a5,0xf87c7c84,0xee777799,0xf67b7b8d,0xfff2f20d,0xd66b6bbd,0xde6f6fb1,0x91c5c554,
  0x60303050,0x02010103,0xce6767a9,0x562b2b7d,0xe7fefe19,0xb5d7d762,0x4dababe6,0xec76769a,
  0x8fcaca45,0x1f82829d,0x89c9c940,0xfa7d7d87,0xeffafa15,0xb25959eb,0x8e4747c9,0xfbf0f00b,
  0x41adadec,0xb3d4d467,0x5fa2a2fd,0x45afafea,0x239c9cbf,0x53a4a4f7,0xe4727296,0x9bc0c05b,
  0x75b7b7c2,0xe1fdfd1c,0x3d9393ae,0x4c26266a,0x6c36365a,0x7e3f3f41,0xf5f7f702,0x83cccc4f,
  0x6834345c,0x51a5a5f4,0xd1e5e534,0xf9f1f108,0xe2717193,0xabd8d873,0x62313153,0x2a15153f,
  0x0804040c,0x95c7c752,0x46232365,0x9dc3c35e,0x30181828,0x379696a1,0x0a05050f,0x2f9a9ab5,
  0x0e070709,0x24121236,0x1b80809b,0xdfe2e23d,0xcdebeb26,0x4e272769,0x7fb2b2cd,0xea75759f,
  0x1209091b,0x1d83839e,0x582c2c74,0x341a1a2e,0x361b1b2d,0xdc6e6eb2,0xb45a5aee,0x5ba0a0fb,
  0xa45252f6,0x763b3b4d,0xb7d6d661,0x7db3b3ce,0x5229297b,0xdde3e33e,0x5e2f2f71,0x13848497,
  0xa65353f5,0xb9d1d168,0x00000000,0xc1eded2c,0x40202060,0xe3fcfc1f,0x79b1b1c8,0xb65b5bed,
  0xd46a6abe,0x8dcbcb46,0x67bebed9,0x7239394b,0x944a4ade,0x984c4cd4,0xb05858e8,0x85cfcf4a,
  0xbbd0d06b,0xc5efef2a,0x4faaaae5,0xedfbfb16,0x864343c5,0x9a4d4dd7,0x66333355,0x11858594,
  0x8a4545cf,0xe9f9f910,0x04020206,0xfe7f7f81,0xa05050f0,0x783c3c44,0x259f9fba,0x4ba8a8e3,
  0xa25151f3,0x5da3a3fe,0x804040c0,0x058f8f8a,0x3f9292ad,0x219d9dbc,0x70383848,0xf1f5f504,
  0x63bcbcdf,0x77b6b6c1,0xafdada75,0x42212163,0x20101030,0xe5ffff1a,0xfdf3f30e,0xbfd2d26d,
  0x81cdcd4c,0x180c0c14,0x26131335,0xc3ecec2f,0xbe5f5fe1,0x359797a2,0x884444cc,0x2e171739,
  0x93c4c457,0x55a7a7f2,0xfc7e7e82,0x7a3d3d47,0xc86464ac,0xba5d5de7,0x3219192b,0xe6737395,
  0xc06060a0,0x19818198,0x9e4f4fd1,0xa3dcdc7f,0x44222266,0x542a2a7e,0x3b9090ab,0x0b888883,
  0x8c4646ca,0xc7eeee29,0x6bb8b8d3,0x2814143c,0xa7dede79,0xbc5e5ee2,0x160b0b1d,0xaddbdb76,
  0xdbe0e03b,0x64323256,0x743a3a4e,0x140a0a1e,0x924949db,0x0c06060a,0x4824246c,0xb85c5ce4,
  0x9fc2c25d,0xbdd3d36e,0x43acacef,0xc46262a6,0x399191a8,0x319595a4,0xd3e4e437,0xf279798b,
  0xd5e7e732,0x8bc8c843,0x6e373759,0xda6d6db7,0x018d8d8c,0xb1d5d564,0x9c4e4ed2,0x49a9a9e0,
  0xd86c6cb4,0xac5656fa,0xf3f4f407,0xcfeaea25,0xca6565af,0xf47a7a8e,0x47aeaee9,0x10080818,
  0x6fbabad5,0xf0787888,0x4a25256f,0x5c2e2e72,0x381c1c24,0x57a6a6f1,0x73b4b4c7,0x97c6c651,
  0xcbe8e823,0xa1dddd7c,0xe874749c,0x3e1f1f21,0x964b4bdd,0x61bdbddc,0x0d8b8b86,0x0f8a8a85,
  0xe0707090,0x7c3e3e42,0x71b5b5c4,0xcc6666aa,0x904848d8,0x06030305,0xf7f6f601,0x1c0e0e12,
  0xc26161a3,0x6a35355f,0xae5757f9,0x69b9b9d0,0x17868691,0x99c1c158,0x3a1d1d27,0x279e9eb9,
  0xd9e1e138,0xebf8f813,0x2b9898b3,0x22111133,0xd26969bb,0xa9d9d970,0x078e8e89,0x339494a7,
  0x2d9b9bb6,0x3c1e1e22,0x15878792,0xc9e9e920,0x87cece49,0xaa5555ff,0x50282878,0xa5dfdf7a,
  0x038c8c8f,0x59a1a1f8,0x09898980,0x1a0d0d17,0x65bfbfda,0xd7e6e631,0x844242c6,0xd06868b8,
  0x824141c3,0x299999b0,0x5a2d2d77,0x1e0f0f11,0x7bb0b0cb,0xa85454fc,0x6dbbbbd6,0x2c16163a
]

_AES_T1 = [
  0xa5c66363,0x84f87c7c,0x99ee7777,0x8df67b7b,0x0dfff2f2,0xbdd66b6b,0xb1de6f6f,0x5491c5c5,
  0x50603030,0x03020101,0xa9ce6767,0x7d562b2b,0x19e7fefe,0x62b5d7d7,0xe64dabab,0x9aec7676,
  0x458fcaca,0x9d1f8282,0x4089c9c9,0x87fa7d7d,0x15effafa,0xebb25959,0xc98e4747,0x0bfbf0f0,
  0xec41adad,0x67b3d4d4,0xfd5fa2a2,0xea45afaf,0xbf239c9c,0xf753a4a4,0x96e47272,0x5b9bc0c0,
  0xc275b7b7,0x1ce1fdfd,0xae3d9393,0x6a4c2626,0x5a6c3636,0x417e3f3f,0x02f5f7f7,0x4f83cccc,
  0x5c683434,0xf451a5a5,0x34d1e5e5,0x08f9f1f1,0x93e27171,0x73abd8d8,0x53623131,0x3f2a1515,
  0x0c080404,0x5295c7c7,0x65462323,0x5e9dc3c3,0x28301818,0xa1379696,0x0f0a0505,0xb52f9a9a,
  0x090e0707,0x36241212,0x9b1b8080,0x3ddfe2e2,0x26cdebeb,0x694e2727,0xcd7fb2b2,0x9fea7575,
  0x1b120909,0x9e1d8383,0x74582c2c,0x2e341a1a,0x2d361b1b,0xb2dc6e6e,0xeeb45a5a,0xfb5ba0a0,
  0xf6a45252,0x4d763b3b,0x61b7d6d6,0xce7db3b3,0x7b522929,0x3edde3e3,0x715e2f2f,0x97138484,
  0xf5a65353,0x68b9d1d1,0x00000000,0x2cc1eded,0x60402020,0x1fe3fcfc,0xc879b1b1,0xedb65b5b,
  0xbed46a6a,0x468dcbcb,0xd967bebe,0x4b723939,0xde944a4a,0xd4984c4c,0xe8b05858,0x4a85cfcf,
  0x6bbbd0d0,0x2ac5efef,0xe54faaaa,0x16edfbfb,0xc5864343,0xd79a4d4d,0x55663333,0x94118585,
  0xcf8a4545,0x10e9f9f9,0x06040202,0x81fe7f7f,0xf0a05050,0x44783c3c,0xba259f9f,0xe34ba8a8,
  0xf3a25151,0xfe5da3a3,0xc0804040,0x8a058f8f,0xad3f9292,0xbc219d9d,0x48703838,0x04f1f5f5,
  0xdf63bcbc,0xc177b6b6,0x75afdada,0x63422121,0x30201010,0x1ae5ffff,0x0efdf3f3,0x6dbfd2d2,
  0x4c81cdcd,0x14180c0c,0x35261313,0x2fc3ecec,0xe1be5f5f,0xa2359797,0xcc884444,0x392e1717,
  0x5793c4c4,0xf255a7a7,0x82fc7e7e,0x477a3d3d,0xacc86464,0xe7ba5d5d,0x2b321919,0x95e67373,
  0xa0c06060,0x98198181,0xd19e4f4f,0x7fa3dcdc,0x66442222,0x7e542a2a,0xab3b9090,0x830b8888,
  0xca8c4646,0x29c7eeee,0xd36bb8b8,0x3c281414,0x79a7dede,0xe2bc5e5e,0x1d160b0b,0x76addbdb,
  0x3bdbe0e0,0x56643232,0x4e743a3a,0x1e140a0a,0xdb924949,0x0a0c0606,0x6c482424,0xe4b85c5c,
  0x5d9fc2c2,0x6ebdd3d3,0xef43acac,0xa6c46262,0xa8399191,0xa4319595,0x37d3e4e4,0x8bf27979,
  0x32d5e7e7,0x438bc8c8,0x596e3737,0xb7da6d6d,0x8c018d8d,0x64b1d5d5,0xd29c4e4e,0xe049a9a9,
  0xb4d86c6c,0xfaac5656,0x07f3f4f4,0x25cfeaea,0xafca6565,0x8ef47a7a,0xe947aeae,0x18100808,
  0xd56fbaba,0x88f07878,0x6f4a2525,0x725c2e2e,0x24381c1c,0xf157a6a6,0xc773b4b4,0x5197c6c6,
  0x23cbe8e8,0x7ca1dddd,0x9ce87474,0x213e1f1f,0xdd964b4b,0xdc61bdbd,0x860d8b8b,0x850f8a8a,
  0x90e07070,0x427c3e3e,0xc471b5b5,0xaacc6666,0xd8904848,0x05060303,0x01f7f6f6,0x121c0e0e,
  0xa3c26161,0x5f6a3535,0xf9ae5757,0xd069b9b9,0x91178686,0x5899c1c1,0x273a1d1d,0xb9279e9e,
  0x38d9e1e1,0x13ebf8f8,0xb32b9898,0x33221111,0xbbd26969,0x70a9d9d9,0x89078e8e,0xa7339494,
  0xb62d9b9b,0x223c1e1e,0x92158787,0x20c9e9e9,0x4987cece,0xffaa5555,0x78502828,0x7aa5dfdf,
  0x8f038c8c,0xf859a1a1,0x80098989,0x171a0d0d,0xda65bfbf,0x31d7e6e6,0xc6844242,0xb8d06868,
  0xc3824141,0xb0299999,0x775a2d2d,0x111e0f0f,0xcb7bb0b0,0xfca85454,0xd66dbbbb,0x3a2c1616
]

_AES_T2 = [
  0x63a5c663,0x7c84f87c,0x7799ee77,0x7b8df67b,0xf20dfff2,0x6bbdd66b,0x6fb1de6f,0xc55491c5,
  0x30506030,0x01030201,0x67a9ce67,0x2b7d562b,0xfe19e7fe,0xd762b5d7,0xabe64dab,0x769aec76,
  0xca458fca,0x829d1f82,0xc94089c9,0x7d87fa7d,0xfa15effa,0x59ebb259,0x47c98e47,0xf00bfbf0,
  0xadec41ad,0xd467b3d4,0xa2fd5fa2,0xafea45af,0x9cbf239c,0xa4f753a4,0x7296e472,0xc05b9bc0,
  0xb7c275b7,0xfd1ce1fd,0x93ae3d93,0x266a4c26,0x365a6c36,0x3f417e3f,0xf702f5f7,0xcc4f83cc,
  0x345c6834,0xa5f451a5,0xe534d1e5,0xf108f9f1,0x7193e271,0xd873abd8,0x31536231,0x153f2a15,
  0x040c0804,0xc75295c7,0x23654623,0xc35e9dc3,0x18283018,0x96a13796,0x050f0a05,0x9ab52f9a,
  0x07090e07,0x12362412,0x809b1b80,0xe23ddfe2,0xeb26cdeb,0x27694e27,0xb2cd7fb2,0x759fea75,
  0x091b1209,0x839e1d83,0x2c74582c,0x1a2e341a,0x1b2d361b,0x6eb2dc6e,0x5aeeb45a,0xa0fb5ba0,
  0x52f6a452,0x3b4d763b,0xd661b7d6,0xb3ce7db3,0x297b5229,0xe33edde3,0x2f715e2f,0x84971384,
  0x53f5a653,0xd168b9d1,0x00000000,0xed2cc1ed,0x20604020,0xfc1fe3fc,0xb1c879b1,0x5bedb65b,
  0x6abed46a,0xcb468dcb,0xbed967be,0x394b7239,0x4ade944a,0x4cd4984c,0x58e8b058,0xcf4a85cf,
  0xd06bbbd0,0xef2ac5ef,0xaae54faa,0xfb16edfb,0x43c58643,0x4dd79a4d,0x33556633,0x85941185,
  0x45cf8a45,0xf910e9f9,0x02060402,0x7f81fe7f,0x50f0a050,0x3c44783c,0x9fba259f,0xa8e34ba8,
  0x51f3a251,0xa3fe5da3,0x40c08040,0x8f8a058f,0x92ad3f92,0x9dbc219d,0x38487038,0xf504f1f5,
  0xbcdf63bc,0xb6c177b6,0xda75afda,0x21634221,0x10302010,0xff1ae5ff,0xf30efdf3,0xd26dbfd2,
  0xcd4c81cd,0x0c14180c,0x13352613,0xec2fc3ec,0x5fe1be5f,0x97a23597,0x44cc8844,0x17392e17,
  0xc45793c4,0xa7f255a7,0x7e82fc7e,0x3d477a3d,0x64acc864,0x5de7ba5d,0x192b3219,0x7395e673,
  0x60a0c060,0x81981981,0x4fd19e4f,0xdc7fa3dc,0x22664422,0x2a7e542a,0x90ab3b90,0x88830b88,
  0x46ca8c46,0xee29c7ee,0xb8d36bb8,0x143c2814,0xde79a7de,0x5ee2bc5e,0x0b1d160b,0xdb76addb,
  0xe03bdbe0,0x32566432,0x3a4e743a,0x0a1e140a,0x49db9249,0x060a0c06,0x246c4824,0x5ce4b85c,
  0xc25d9fc2,0xd36ebdd3,0xacef43ac,0x62a6c462,0x91a83991,0x95a43195,0xe437d3e4,0x798bf279,
  0xe732d5e7,0xc8438bc8,0x37596e37,0x6db7da6d,0x8d8c018d,0xd564b1d5,0x4ed29c4e,0xa9e049a9,
  0x6cb4d86c,0x56faac56,0xf407f3f4,0xea25cfea,0x65afca65,0x7a8ef47a,0xaee947ae,0x08181008,
  0xbad56fba,0x7888f078,0x256f4a25,0x2e725c2e,0x1c24381c,0xa6f157a6,0xb4c773b4,0xc65197c6,
  0xe823cbe8,0xdd7ca1dd,0x749ce874,0x1f213e1f,0x4bdd964b,0xbddc61bd,0x8b860d8b,0x8a850f8a,
  0x7090e070,0x3e427c3e,0xb5c471b5,0x66aacc66,0x48d89048,0x03050603,0xf601f7f6,0x0e121c0e,
  0x61a3c261,0x355f6a35,0x57f9ae57,0xb9d069b9,0x86911786,0xc15899c1,0x1d273a1d,0x9eb9279e,
  0xe138d9e1,0xf813ebf8,0x98b32b98,0x11332211,0x69bbd269,0xd970a9d9,0x8e89078e,0x94a73394,
  0x9bb62d9b,0x1e223c1e,0x87921587,0xe920c9e9,0xce4987ce,0x55ffaa55,0x28785028,0xdf7aa5df,
  0x8c8f038c,0xa1f859a1,0x89800989,0x0d171a0d,0xbfda65bf,0xe631d7e6,0x42c68442,0x68b8d068,
  0x41c38241,0x99b02999,0x2d775a2d,0x0f111e0f,0xb0cb7bb0,0x54fca854,0xbbd66dbb,0x163a2c16
]

_AES_T3 = [
  0x6363a5c6,0x7c7c84f8,0x777799ee,0x7b7b8df6,0xf2f20dff,0x6b6bbdd6,0x6f6fb1de,0xc5c55491,
  0x30305060,0x01010302,0x6767a9ce,0x2b2b7d56,0xfefe19e7,0xd7d762b5,0xababe64d,0x76769aec,
  0xcaca458f,0x82829d1f,0xc9c94089,0x7d7d87fa,0xfafa15ef,0x5959ebb2,0x4747c98e,0xf0f00bfb,
  0xadadec41,0xd4d467b3,0xa2a2fd5f,0xafafea45,0x9c9cbf23,0xa4a4f753,0x727296e4,0xc0c05b9b,
  0xb7b7c275,0xfdfd1ce1,0x9393ae3d,0x26266a4c,0x36365a6c,0x3f3f417e,0xf7f702f5,0xcccc4f83,
  0x34345c68,0xa5a5f451,0xe5e534d1,0xf1f108f9,0x717193e2,0xd8d873ab,0x31315362,0x15153f2a,
  0x04040c08,0xc7c75295,0x23236546,0xc3c35e9d,0x18182830,0x9696a137,0x05050f0a,0x9a9ab52f,
  0x0707090e,0x12123624,0x80809b1b,0xe2e23ddf,0xebeb26cd,0x2727694e,0xb2b2cd7f,0x75759fea,
  0x09091b12,0x83839e1d,0x2c2c7458,0x1a1a2e34,0x1b1b2d36,0x6e6eb2dc,0x5a5aeeb4,0xa0a0fb5b,
  0x5252f6a4,0x3b3b4d76,0xd6d661b7,0xb3b3ce7d,0x29297b52,0xe3e33edd,0x2f2f715e,0x84849713,
  0x5353f5a6,0xd1d168b9,0x00000000,0xeded2cc1,0x20206040,0xfcfc1fe3,0xb1b1c879,0x5b5bedb6,
  0x6a6abed4,0xcbcb468d,0xbebed967,0x39394b72,0x4a4ade94,0x4c4cd498,0x5858e8b0,0xcfcf4a85,
  0xd0d06bbb,0xefef2ac5,0xaaaae54f,0xfbfb16ed,0x4343c586,0x4d4dd79a,0x33335566,0x85859411,
  0x4545cf8a,0xf9f910e9,0x02020604,0x7f7f81fe,0x5050f0a0,0x3c3c4478,0x9f9fba25,0xa8a8e34b,
  0x5151f3a2,0xa3a3fe5d,0x4040c080,0x8f8f8a05,0x9292ad3f,0x9d9dbc21,0x38384870,0xf5f504f1,
  0xbcbcdf63,0xb6b6c177,0xdada75af,0x21216342,0x10103020,0xffff1ae5,0xf3f30efd,0xd2d26dbf,
  0xcdcd4c81,0x0c0c1418,0x13133526,0xecec2fc3,0x5f5fe1be,0x9797a235,0x4444cc88,0x1717392e,
  0xc4c45793,0xa7a7f255,0x7e7e82fc,0x3d3d477a,0x6464acc8,0x5d5de7ba,0x19192b32,0x737395e6,
  0x6060a0c0,0x81819819,0x4f4fd19e,0xdcdc7fa3,0x22226644,0x2a2a7e54,0x9090ab3b,0x8888830b,
  0x4646ca8c,0xeeee29c7,0xb8b8d36b,0x14143c28,0xdede79a7,0x5e5ee2bc,0x0b0b1d16,0xdbdb76ad,
  0xe0e03bdb,0x32325664,0x3a3a4e74,0x0a0a1e14,0x4949db92,0x06060a0c,0x24246c48,0x5c5ce4b8,
  0xc2c25d9f,0xd3d36ebd,0xacacef43,0x6262a6c4,0x9191a839,0x9595a431,0xe4e437d3,0x79798bf2,
  0xe7e732d5,0xc8c8438b,0x3737596e,0x6d6db7da,0x8d8d8c01,0xd5d564b1,0x4e4ed29c,0xa9a9e049,
  0x6c6cb4d8,0x5656faac,0xf4f407f3,0xeaea25cf,0x6565afca,0x7a7a8ef4,0xaeaee947,0x08081810,
  0xbabad56f,0x787888f0,0x25256f4a,0x2e2e725c,0x1c1c2438,0xa6a6f157,0xb4b4c773,0xc6c65197,
  0xe8e823cb,0xdddd7ca1,0x74749ce8,0x1f1f213e,0x4b4bdd96,0xbdbddc61,0x8b8b860d,0x8a8a850f,
  0x707090e0,0x3e3e427c,0xb5b5c471,0x6666aacc,0x4848d890,0x03030506,0xf6f601f7,0x0e0e121c,
  0x6161a3c2,0x35355f6a,0x5757f9ae,0xb9b9d069,0x86869117,0xc1c15899,0x1d1d273a,0x9e9eb927,
  0xe1e138d9,0xf8f813eb,0x9898b32b,0x11113322,0x6969bbd2,0xd9d970a9,0x8e8e8907,0x9494a733,
  0x9b9bb62d,0x1e1e223c,0x87879215,0xe9e920c9,0xcece4987,0x5555ffaa,0x28287850,0xdfdf7aa5,
  0x8c8c8f03,0xa1a1f859,0x89898009,0x0d0d171a,0xbfbfda65,0xe6e631d7,0x4242c684,0x6868b8d0,
  0x4141c382,0x9999b029,0x2d2d775a,0x0f0f111e,0xb0b0cb7b,0x5454fca8,0xbbbbd66d,0x16163a2c
]

_AES_TD0 = [
  0x51f4a750,0x7e416553,0x1a17a4c3,0x3a275e96,0x3bab6bcb,0x1f9d45f1,0xacfa58ab,0x4be30393,
  0x2030fa55,0xad766df6,0x88cc7691,0xf5024c25,0x4fe5d7fc,0xc52acbd7,0x26354480,0xb562a38f,
  0xdeb15a49,0x25ba1b67,0x45ea0e98,0x5dfec0e1,0xc32f7502,0x814cf012,0x8d4697a3,0x6bd3f9c6,
  0x038f5fe7,0x15929c95,0xbf6d7aeb,0x955259da,0xd4be832d,0x587421d3,0x49e06929,0x8ec9c844,
  0x75c2896a,0xf48e7978,0x99583e6b,0x27b971dd,0xbee14fb6,0xf088ad17,0xc920ac66,0x7dce3ab4,
  0x63df4a18,0xe51a3182,0x97513360,0x62537f45,0xb16477e0,0xbb6bae84,0xfe81a01c,0xf9082b94,
  0x70486858,0x8f45fd19,0x94de6c87,0x527bf8b7,0xab73d323,0x724b02e2,0xe31f8f57,0x6655ab2a,
  0xb2eb2807,0x2fb5c203,0x86c57b9a,0xd33708a5,0x302887f2,0x23bfa5b2,0x02036aba,0xed16825c,
  0x8acf1c2b,0xa779b492,0xf307f2f0,0x4e69e2a1,0x65daf4cd,0x0605bed5,0xd134621f,0xc4a6fe8a,
  0x342e539d,0xa2f355a0,0x058ae132,0xa4f6eb75,0x0b83ec39,0x4060efaa,0x5e719f06,0xbd6e1051,
  0x3e218af9,0x96dd063d,0xdd3e05ae,0x4de6bd46,0x91548db5,0x71c45d05,0x0406d46f,0x605015ff,
  0x1998fb24,0xd6bde997,0x894043cc,0x67d99e77,0xb0e842bd,0x07898b88,0xe7195b38,0x79c8eedb,
  0xa17c0a47,0x7c420fe9,0xf8841ec9,0x00000000,0x09808683,0x322bed48,0x1e1170ac,0x6c5a724e,
  0xfd0efffb,0x0f853856,0x3daed51e,0x362d3927,0x0a0fd964,0x685ca621,0x9b5b54d1,0x24362e3a,
  0x0c0a67b1,0x9357e70f,0xb4ee96d2,0x1b9b919e,0x80c0c54f,0x61dc20a2,0x5a774b69,0x1c121a16,
  0xe293ba0a,0xc0a02ae5,0x3c22e043,0x121b171d,0x0e090d0b,0xf28bc7ad,0x2db6a8b9,0x141ea9c8,
  0x57f11985,0xaf75074c,0xee99ddbb,0xa37f60fd,0xf701269f,0x5c72f5bc,0x44663bc5,0x5bfb7e34,
  0x8b432976,0xcb23c6dc,0xb6edfc68,0xb8e4f163,0xd731dcca,0x42638510,0x13972240,0x84c61120,
  0x854a247d,0xd2bb3df8,0xaef93211,0xc729a16d,0x1d9e2f4b,0xdcb230f3,0x0d8652ec,0x77c1e3d0,
  0x2bb3166c,0xa970b999,0x119448fa,0x47e96422,0xa8fc8cc4,0xa0f03f1a,0x567d2cd8,0x223390ef,
  0x87494ec7,0xd938d1c1,0x8ccaa2fe,0x98d40b36,0xa6f581cf,0xa57ade28,0xdab78e26,0x3fadbfa4,
  0x2c3a9de4,0x5078920d,0x6a5fcc9b,0x547e4662,0xf68d13c2,0x90d8b8e8,0x2e39f75e,0x82c3aff5,
  0x9f5d80be,0x69d0937c,0x6fd52da9,0xcf2512b3,0xc8ac993b,0x10187da7,0xe89c636e,0xdb3bbb7b,
  0xcd267809,0x6e5918f4,0xec9ab701,0x834f9aa8,0xe6956e65,0xaaffe67e,0x21bccf08,0xef15e8e6,
  0xbae79bd9,0x4a6f36ce,0xea9f09d4,0x29b07cd6,0x31a4b2af,0x2a3f2331,0xc6a59430,0x35a266c0,
  0x744ebc37,0xfc82caa6,0xe090d0b0,0x33a7d815,0xf104984a,0x41ecdaf7,0x7fcd500e,0x1791f62f,
  0x764dd68d,0x43efb04d,0xccaa4d54,0xe49604df,0x9ed1b5e3,0x4c6a881b,0xc12c1fb8,0x4665517f,
  0x9d5eea04,0x018c355d,0xfa877473,0xfb0b412e,0xb3671d5a,0x92dbd252,0xe9105633,0x6dd64713,
  0x9ad7618c,0x37a10c7a,0x59f8148e,0xeb133c89,0xcea927ee,0xb761c935,0xe11ce5ed,0x7a47b13c,
  0x9cd2df59,0x55f2733f,0x1814ce79,0x73c737bf,0x53f7cdea,0x5ffdaa5b,0xdf3d6f14,0x7844db86,
  0xcaaff381,0xb968c43e,0x3824342c,0xc2a3405f,0x161dc372,0xbce2250c,0x283c498b,0xff0d9541,
  0x39a80171,0x080cb3de,0xd8b4e49c,0x6456c190,0x7bcb8461,0xd532b670,0x486c5c74,0xd0b85742
]

_AES_TD1 = [
  0x5051f4a7,0x537e4165,0xc31a17a4,0x963a275e,0xcb3bab6b,0xf11f9d45,0xabacfa58,0x934be303,
  0x552030fa,0xf6ad766d,0x9188cc76,0x25f5024c,0xfc4fe5d7,0xd7c52acb,0x80263544,0x8fb562a3,
  0x49deb15a,0x6725ba1b,0x9845ea0e,0xe15dfec0,0x02c32f75,0x12814cf0,0xa38d4697,0xc66bd3f9,
  0xe7038f5f,0x9515929c,0xebbf6d7a,0xda955259,0x2dd4be83,0xd3587421,0x2949e069,0x448ec9c8,
  0x6a75c289,0x78f48e79,0x6b99583e,0xdd27b971,0xb6bee14f,0x17f088ad,0x66c920ac,0xb47dce3a,
  0x1863df4a,0x82e51a31,0x60975133,0x4562537f,0xe0b16477,0x84bb6bae,0x1cfe81a0,0x94f9082b,
  0x58704868,0x198f45fd,0x8794de6c,0xb7527bf8,0x23ab73d3,0xe2724b02,0x57e31f8f,0x2a6655ab,
  0x07b2eb28,0x032fb5c2,0x9a86c57b,0xa5d33708,0xf2302887,0xb223bfa5,0xba02036a,0x5ced1682,
  0x2b8acf1c,0x92a779b4,0xf0f307f2,0xa14e69e2,0xcd65daf4,0xd50605be,0x1fd13462,0x8ac4a6fe,
  0x9d342e53,0xa0a2f355,0x32058ae1,0x75a4f6eb,0x390b83ec,0xaa4060ef,0x065e719f,0x51bd6e10,
  0xf93e218a,0x3d96dd06,0xaedd3e05,0x464de6bd,0xb591548d,0x0571c45d,0x6f0406d4,0xff605015,
  0x241998fb,0x97d6bde9,0xcc894043,0x7767d99e,0xbdb0e842,0x8807898b,0x38e7195b,0xdb79c8ee,
  0x47a17c0a,0xe97c420f,0xc9f8841e,0x00000000,0x83098086,0x48322bed,0xac1e1170,0x4e6c5a72,
  0xfbfd0eff,0x560f8538,0x1e3daed5,0x27362d39,0x640a0fd9,0x21685ca6,0xd19b5b54,0x3a24362e,
  0xb10c0a67,0x0f9357e7,0xd2b4ee96,0x9e1b9b91,0x4f80c0c5,0xa261dc20,0x695a774b,0x161c121a,
  0x0ae293ba,0xe5c0a02a,0x433c22e0,0x1d121b17,0x0b0e090d,0xadf28bc7,0xb92db6a8,0xc8141ea9,
  0x8557f119,0x4caf7507,0xbbee99dd,0xfda37f60,0x9ff70126,0xbc5c72f5,0xc544663b,0x345bfb7e,
  0x768b4329,0xdccb23c6,0x68b6edfc,0x63b8e4f1,0xcad731dc,0x10426385,0x40139722,0x2084c611,
  0x7d854a24,0xf8d2bb3d,0x11aef932,0x6dc729a1,0x4b1d9e2f,0xf3dcb230,0xec0d8652,0xd077c1e3,
  0x6c2bb316,0x99a970b9,0xfa119448,0x2247e964,0xc4a8fc8c,0x1aa0f03f,0xd8567d2c,0xef223390,
  0xc787494e,0xc1d938d1,0xfe8ccaa2,0x3698d40b,0xcfa6f581,0x28a57ade,0x26dab78e,0xa43fadbf,
  0xe42c3a9d,0x0d507892,0x9b6a5fcc,0x62547e46,0xc2f68d13,0xe890d8b8,0x5e2e39f7,0xf582c3af,
  0xbe9f5d80,0x7c69d093,0xa96fd52d,0xb3cf2512,0x3bc8ac99,0xa710187d,0x6ee89c63,0x7bdb3bbb,
  0x09cd2678,0xf46e5918,0x01ec9ab7,0xa8834f9a,0x65e6956e,0x7eaaffe6,0x0821bccf,0xe6ef15e8,
  0xd9bae79b,0xce4a6f36,0xd4ea9f09,0xd629b07c,0xaf31a4b2,0x312a3f23,0x30c6a594,0xc035a266,
  0x37744ebc,0xa6fc82ca,0xb0e090d0,0x1533a7d8,0x4af10498,0xf741ecda,0x0e7fcd50,0x2f1791f6,
  0x8d764dd6,0x4d43efb0,0x54ccaa4d,0xdfe49604,0xe39ed1b5,0x1b4c6a88,0xb8c12c1f,0x7f466551,
  0x049d5eea,0x5d018c35,0x73fa8774,0x2efb0b41,0x5ab3671d,0x5292dbd2,0x33e91056,0x136dd647,
  0x8c9ad761,0x7a37a10c,0x8e59f814,0x89eb133c,0xeecea927,0x35b761c9,0xede11ce5,0x3c7a47b1,
  0x599cd2df,0x3f55f273,0x791814ce,0xbf73c737,0xea53f7cd,0x5b5ffdaa,0x14df3d6f,0x867844db,
  0x81caaff3,0x3eb968c4,0x2c382434,0x5fc2a340,0x72161dc3,0x0cbce225,0x8b283c49,0x41ff0d95,
  0x7139a801,0xde080cb3,0x9cd8b4e4,0x906456c1,0x617bcb84,0x70d532b6,0x74486c5c,0x42d0b857
]

_AES_TD2 = [
  0xa75051f4,0x65537e41,0xa4c31a17,0x5e963a27,0x6bcb3bab,0x45f11f9d,0x58abacfa,0x03934be3,
  0xfa552030,0x6df6ad76,0x769188cc,0x4c25f502,0xd7fc4fe5,0xcbd7c52a,0x44802635,0xa38fb562,
  0x5a49deb1,0x1b6725ba,0x0e9845ea,0xc0e15dfe,0x7502c32f,0xf012814c,0x97a38d46,0xf9c66bd3,
  0x5fe7038f,0x9c951592,0x7aebbf6d,0x59da9552,0x832dd4be,0x21d35874,0x692949e0,0xc8448ec9,
  0x896a75c2,0x7978f48e,0x3e6b9958,0x71dd27b9,0x4fb6bee1,0xad17f088,0xac66c920,0x3ab47dce,
  0x4a1863df,0x3182e51a,0x33609751,0x7f456253,0x77e0b164,0xae84bb6b,0xa01cfe81,0x2b94f908,
  0x68587048,0xfd198f45,0x6c8794de,0xf8b7527b,0xd323ab73,0x02e2724b,0x8f57e31f,0xab2a6655,
  0x2807b2eb,0xc2032fb5,0x7b9a86c5,0x08a5d337,0x87f23028,0xa5b223bf,0x6aba0203,0x825ced16,
  0x1c2b8acf,0xb492a779,0xf2f0f307,0xe2a14e69,0xf4cd65da,0xbed50605,0x621fd134,0xfe8ac4a6,
  0x539d342e,0x55a0a2f3,0xe132058a,0xeb75a4f6,0xec390b83,0xefaa4060,0x9f065e71,0x1051bd6e,
  0x8af93e21,0x063d96dd,0x05aedd3e,0xbd464de6,0x8db59154,0x5d0571c4,0xd46f0406,0x15ff6050,
  0xfb241998,0xe997d6bd,0x43cc8940,0x9e7767d9,0x42bdb0e8,0x8b880789,0x5b38e719,0xeedb79c8,
  0x0a47a17c,0x0fe97c42,0x1ec9f884,0x00000000,0x86830980,0xed48322b,0x70ac1e11,0x724e6c5a,
  0xfffbfd0e,0x38560f85,0xd51e3dae,0x3927362d,0xd9640a0f,0xa621685c,0x54d19b5b,0x2e3a2436,
  0x67b10c0a,0xe70f9357,0x96d2b4ee,0x919e1b9b,0xc54f80c0,0x20a261dc,0x4b695a77,0x1a161c12,
  0xba0ae293,0x2ae5c0a0,0xe0433c22,0x171d121b,0x0d0b0e09,0xc7adf28b,0xa8b92db6,0xa9c8141e,
  0x198557f1,0x074caf75,0xddbbee99,0x60fda37f,0x269ff701,0xf5bc5c72,0x3bc54466,0x7e345bfb,
  0x29768b43,0xc6dccb23,0xfc68b6ed,0xf163b8e4,0xdccad731,0x85104263,0x22401397,0x112084c6,
  0x247d854a,0x3df8d2bb,0x3211aef9,0xa16dc729,0x2f4b1d9e,0x30f3dcb2,0x52ec0d86,0xe3d077c1,
  0x166c2bb3,0xb999a970,0x48fa1194,0x642247e9,0x8cc4a8fc,0x3f1aa0f0,0x2cd8567d,0x90ef2233,
  0x4ec78749,0xd1c1d938,0xa2fe8cca,0x0b3698d4,0x81cfa6f5,0xde28a57a,0x8e26dab7,0xbfa43fad,
  0x9de42c3a,0x920d5078,0xcc9b6a5f,0x4662547e,0x13c2f68d,0xb8e890d8,0xf75e2e39,0xaff582c3,
  0x80be9f5d,0x937c69d0,0x2da96fd5,0x12b3cf25,0x993bc8ac,0x7da71018,0x636ee89c,0xbb7bdb3b,
  0x7809cd26,0x18f46e59,0xb701ec9a,0x9aa8834f,0x6e65e695,0xe67eaaff,0xcf0821bc,0xe8e6ef15,
  0x9bd9bae7,0x36ce4a6f,0x09d4ea9f,0x7cd629b0,0xb2af31a4,0x23312a3f,0x9430c6a5,0x66c035a2,
  0xbc37744e,0xcaa6fc82,0xd0b0e090,0xd81533a7,0x984af104,0xdaf741ec,0x500e7fcd,0xf62f1791,
  0xd68d764d,0xb04d43ef,0x4d54ccaa,0x04dfe496,0xb5e39ed1,0x881b4c6a,0x1fb8c12c,0x517f4665,
  0xea049d5e,0x355d018c,0x7473fa87,0x412efb0b,0x1d5ab367,0xd25292db,0x5633e910,0x47136dd6,
  0x618c9ad7,0x0c7a37a1,0x148e59f8,0x3c89eb13,0x27eecea9,0xc935b761,0xe5ede11c,0xb13c7a47,
  0xdf599cd2,0x733f55f2,0xce791814,0x37bf73c7,0xcdea53f7,0xaa5b5ffd,0x6f14df3d,0xdb867844,
  0xf381caaf,0xc43eb968,0x342c3824,0x405fc2a3,0xc372161d,0x250cbce2,0x498b283c,0x9541ff0d,
  0x017139a8,0xb3de080c,0xe49cd8b4,0xc1906456,0x84617bcb,0xb670d532,0x5c74486c,0x5742d0b8
]

_AES_TD3 = [
  0xf4a75051,0x4165537e,0x17a4c31a,0x275e963a,0xab6bcb3b,0x9d45f11f,0xfa58abac,0xe303934b,
  0x30fa5520,0x766df6ad,0xcc769188,0x024c25f5,0xe5d7fc4f,0x2acbd7c5,0x35448026,0x62a38fb5,
  0xb15a49de,0xba1b6725,0xea0e9845,0xfec0e15d,0x2f7502c3,0x4cf01281,0x4697a38d,0xd3f9c66b,
  0x8f5fe703,0x929c9515,0x6d7aebbf,0x5259da95,0xbe832dd4,0x7421d358,0xe0692949,0xc9c8448e,
  0xc2896a75,0x8e7978f4,0x583e6b99,0xb971dd27,0xe14fb6be,0x88ad17f0,0x20ac66c9,0xce3ab47d,
  0xdf4a1863,0x1a3182e5,0x51336097,0x537f4562,0x6477e0b1,0x6bae84bb,0x81a01cfe,0x082b94f9,
  0x48685870,0x45fd198f,0xde6c8794,0x7bf8b752,0x73d323ab,0x4b02e272,0x1f8f57e3,0x55ab2a66,
  0xeb2807b2,0xb5c2032f,0xc57b9a86,0x3708a5d3,0x2887f230,0xbfa5b223,0x036aba02,0x16825ced,
  0xcf1c2b8a,0x79b492a7,0x07f2f0f3,0x69e2a14e,0xdaf4cd65,0x05bed506,0x34621fd1,0xa6fe8ac4,
  0x2e539d34,0xf355a0a2,0x8ae13205,0xf6eb75a4,0x83ec390b,0x60efaa40,0x719f065e,0x6e1051bd,
  0x218af93e,0xdd063d96,0x3e05aedd,0xe6bd464d,0x548db591,0xc45d0571,0x06d46f04,0x5015ff60,
  0x98fb2419,0xbde997d6,0x4043cc89,0xd99e7767,0xe842bdb0,0x898b8807,0x195b38e7,0xc8eedb79,
  0x7c0a47a1,0x420fe97c,0x841ec9f8,0x00000000,0x80868309,0x2bed4832,0x1170ac1e,0x5a724e6c,
  0x0efffbfd,0x8538560f,0xaed51e3d,0x2d392736,0x0fd9640a,0x5ca62168,0x5b54d19b,0x362e3a24,
  0x0a67b10c,0x57e70f93,0xee96d2b4,0x9b919e1b,0xc0c54f80,0xdc20a261,0x774b695a,0x121a161c,
  0x93ba0ae2,0xa02ae5c0,0x22e0433c,0x1b171d12,0x090d0b0e,0x8bc7adf2,0xb6a8b92d,0x1ea9c814,
  0xf1198557,0x75074caf,0x99ddbbee,0x7f60fda3,0x01269ff7,0x72f5bc5c,0x663bc544,0xfb7e345b,
  0x4329768b,0x23c6dccb,0xedfc68b6,0xe4f163b8,0x31dccad7,0x63851042,0x97224013,0xc6112084,
  0x4a247d85,0xbb3df8d2,0xf93211ae,0x29a16dc7,0x9e2f4b1d,0xb230f3dc,0x8652ec0d,0xc1e3d077,
  0xb3166c2b,0x70b999a9,0x9448fa11,0xe9642247,0xfc8cc4a8,0xf03f1aa0,0x7d2cd856,0x3390ef22,
  0x494ec787,0x38d1c1d9,0xcaa2fe8c,0xd40b3698,0xf581cfa6,0x7ade28a5,0xb78e26da,0xadbfa43f,
  0x3a9de42c,0x78920d50,0x5fcc9b6a,0x7e466254,0x8d13c2f6,0xd8b8e890,0x39f75e2e,0xc3aff582,
  0x5d80be9f,0xd0937c69,0xd52da96f,0x2512b3cf,0xac993bc8,0x187da710,0x9c636ee8,0x3bbb7bdb,
  0x267809cd,0x5918f46e,0x9ab701ec,0x4f9aa883,0x956e65e6,0xffe67eaa,0xbccf0821,0x15e8e6ef,
  0xe79bd9ba,0x6f36ce4a,0x9f09d4ea,0xb07cd629,0xa4b2af31,0x3f23312a,0xa59430c6,0xa266c035,
  0x4ebc3774,0x82caa6fc,0x90d0b0e0,0xa7d81533,0x04984af1,0xecdaf741,0xcd500e7f,0x91f62f17,
  0x4dd68d76,0xefb04d43,0xaa4d54cc,0x9604dfe4,0xd1b5e39e,0x6a881b4c,0x2c1fb8c1,0x65517f46,
  0x5eea049d,0x8c355d01,0x877473fa,0x0b412efb,0x671d5ab3,0xdbd25292,0x105633e9,0xd647136d,
  0xd7618c9a,0xa10c7a37,0xf8148e59,0x133c89eb,0xa927eece,0x61c935b7,0x1ce5ede1,0x47b13c7a,
  0xd2df599c,0xf2733f55,0x14ce7918,0xc737bf73,0xf7cdea53,0xfdaa5b5f,0x3d6f14df,0x44db8678,
  0xaff381ca,0x68c43eb9,0x24342c38,0xa3405fc2,0x1dc37216,0xe2250cbc,0x3c498b28,0x0d9541ff,
  0xa8017139,0x0cb3de08,0xb4e49cd8,0x56c19064,0xcb84617b,0x32b670d5,0x6c5c7448,0xb85742d0
]

# End of AES tables

def aes_encrypt(text, aes_key, aes_iv):
  SB, RC = _AES_SB, _AES_RC
  T0, T1, T2, T3 = _AES_T0, _AES_T1, _AES_T2, _AES_T3
  M32 = 0xffffffff

  key = aes_key.encode("UTF-8")
  nk = len(key) // 4
  nr = {16:10, 24:12, 32:14}[len(key)]

  w = []
  for i in range(nk):
    w.append(int.from_bytes(key[i*4:i*4+4], "big"))

  for i in range(nk, 4 * (nr + 1)):
    t = w[i-1]

    if i % nk == 0:
      t = ((SB[(t >> 16) & 0xff] ^ RC[i // nk - 1]) << 24 | SB[(t >> 8) & 0xff] << 16 | SB[t & 0xff] << 8 | SB[(t >> 24) & 0xff])
    elif nk > 6 and i % nk == 4:
      t = (SB[(t >> 24) & 0xff] << 24 | SB[(t >> 16) & 0xff] << 16 | SB[(t >> 8) & 0xff] << 8 | SB[t & 0xff])

    w.append(w[i-nk] ^ t)

  rk = []
  for r in range(nr + 1):
    rk.append((w[r*4] << 96) | (w[r*4+1] << 64) | (w[r*4+2] << 32) | w[r*4+3])

  def enc_block(s):
    s ^= rk[0]

    for rnd in range(1, nr):
      b0  = (s >> 120) & 0xff
      b1  = (s >> 112) & 0xff
      b2  = (s >> 104) & 0xff
      b3  = (s >> 96) & 0xff
      b4  = (s >> 88) & 0xff
      b5  = (s >> 80) & 0xff
      b6  = (s >> 72) & 0xff
      b7  = (s >> 64) & 0xff
      b8  = (s >> 56) & 0xff
      b9  = (s >> 48) & 0xff
      b10 = (s >> 40) & 0xff
      b11 = (s >> 32) & 0xff
      b12 = (s >> 24) & 0xff
      b13 = (s >> 16) & 0xff
      b14 = (s >> 8) & 0xff
      b15 = s & 0xff

      c0 = (T0[b0] ^ T1[b5] ^ T2[b10] ^ T3[b15]) & M32
      c1 = (T0[b4] ^ T1[b9] ^ T2[b14] ^ T3[b3]) & M32
      c2 = (T0[b8] ^ T1[b13] ^ T2[b2] ^ T3[b7]) & M32
      c3 = (T0[b12] ^ T1[b1] ^ T2[b6] ^ T3[b11]) & M32

      s = ((c0 << 96) | (c1 << 64) | (c2 << 32) | c3) ^ rk[rnd]

    b0  = (s >> 120) & 0xff
    b1  = (s >> 112) & 0xff
    b2  = (s >> 104) & 0xff
    b3  = (s >> 96) & 0xff
    b4  = (s >> 88) & 0xff
    b5  = (s >> 80) & 0xff
    b6  = (s >> 72) & 0xff
    b7  = (s >> 64) & 0xff
    b8  = (s >> 56) & 0xff
    b9  = (s >> 48) & 0xff
    b10 = (s >> 40) & 0xff
    b11 = (s >> 32) & 0xff
    b12 = (s >> 24) & 0xff
    b13 = (s >> 16) & 0xff
    b14 = (s >> 8) & 0xff
    b15 = s & 0xff

    s = (SB[b0] << 120 | SB[b5] << 112 | SB[b10] << 104 | SB[b15] << 96 | SB[b4] << 88 | SB[b9] << 80 | SB[b14] << 72 | SB[b3] << 64 | SB[b8] << 56 | SB[b13] << 48 | SB[b2] << 40 | SB[b7] << 32 | SB[b12] << 24 | SB[b1] << 16 | SB[b6] << 8 | SB[b11])

    return s ^ rk[nr]

  data = text.encode("UTF-8")
  pl = 16 - len(data) % 16
  data += bytes([pl] * pl)

  prev = int.from_bytes(aes_iv.encode("UTF-8"), "big")

  out = bytearray()
  for i in range(0, len(data), 16):
    block = int.from_bytes(data[i:i+16], "big") ^ prev

    prev = enc_block(block)
    out.extend(prev.to_bytes(16, "big"))

  return b64encode(bytes(out)).decode("UTF-8")

def aes_decrypt(text, aes_key, aes_iv):
  SB, SI, RC = _AES_SB, _AES_SI, _AES_RC
  TD0, TD1, TD2, TD3 = _AES_TD0, _AES_TD1, _AES_TD2, _AES_TD3
  M32 = 0xffffffff

  key = aes_key.encode("UTF-8")
  nk = len(key) // 4
  nr = {16:10, 24:12, 32:14}[len(key)]

  w = []
  for i in range(nk):
    w.append(int.from_bytes(key[i*4:i*4+4], "big"))

  for i in range(nk, 4 * (nr + 1)):
    t = w[i-1]

    if i % nk == 0:
      t = ((SB[(t >> 16) & 0xff] ^ RC[i // nk - 1]) << 24 | SB[(t >> 8) & 0xff] << 16 | SB[t & 0xff] << 8 | SB[(t >> 24) & 0xff])
    elif nk > 6 and i % nk == 4:
      t = (SB[(t >> 24) & 0xff] << 24 | SB[(t >> 16) & 0xff] << 16 | SB[(t >> 8) & 0xff] << 8 | SB[t & 0xff])

    w.append(w[i-nk] ^ t)

  rk_enc = []
  for r in range(nr + 1):
    rk_enc.append((w[r*4] << 96) | (w[r*4+1] << 64) | (w[r*4+2] << 32) | w[r*4+3])

  drk = [0] * (nr + 1)
  drk[0] = rk_enc[nr]
  drk[nr] = rk_enc[0]

  for r in range(1, nr):
    ek = rk_enc[nr - r]
    words = [(ek >> s) & M32 for s in (96, 64, 32, 0)]

    mc = []
    for col in words:
      b0 = (col >> 24) & 0xff
      b1 = (col >> 16) & 0xff
      b2 = (col >> 8) & 0xff
      b3 = col & 0xff

      mc.append((TD0[SB[b0]] ^ TD1[SB[b1]] ^ TD2[SB[b2]] ^ TD3[SB[b3]]) & M32)

    drk[r] = (mc[0] << 96) | (mc[1] << 64) | (mc[2] << 32) | mc[3]

  def dec_block(s):
    s ^= drk[0]

    for rnd in range(1, nr):
      b0  = (s >> 120) & 0xff
      b1  = (s >> 112) & 0xff
      b2  = (s >> 104) & 0xff
      b3  = (s >> 96) & 0xff
      b4  = (s >> 88) & 0xff
      b5  = (s >> 80) & 0xff
      b6  = (s >> 72) & 0xff
      b7  = (s >> 64) & 0xff
      b8  = (s >> 56) & 0xff
      b9  = (s >> 48) & 0xff
      b10 = (s >> 40) & 0xff
      b11 = (s >> 32) & 0xff
      b12 = (s >> 24) & 0xff
      b13 = (s >> 16) & 0xff
      b14 = (s >> 8) & 0xff
      b15 = s & 0xff

      c0 = (TD0[b0] ^ TD1[b13] ^ TD2[b10] ^ TD3[b7]) & M32
      c1 = (TD0[b4] ^ TD1[b1] ^ TD2[b14] ^ TD3[b11]) & M32
      c2 = (TD0[b8] ^ TD1[b5] ^ TD2[b2] ^ TD3[b15]) & M32
      c3 = (TD0[b12] ^ TD1[b9] ^ TD2[b6] ^ TD3[b3]) & M32

      s = ((c0 << 96) | (c1 << 64) | (c2 << 32) | c3) ^ drk[rnd]

    b0  = (s >> 120) & 0xff
    b1  = (s >> 112) & 0xff
    b2  = (s >> 104) & 0xff
    b3  = (s >> 96) & 0xff
    b4  = (s >> 88) & 0xff
    b5  = (s >> 80) & 0xff
    b6  = (s >> 72) & 0xff
    b7  = (s >> 64) & 0xff
    b8  = (s >> 56) & 0xff
    b9  = (s >> 48) & 0xff
    b10 = (s >> 40) & 0xff
    b11 = (s >> 32) & 0xff
    b12 = (s >> 24) & 0xff
    b13 = (s >> 16) & 0xff
    b14 = (s >> 8) & 0xff
    b15 = s & 0xff

    s = (SI[b0] << 120 | SI[b13] << 112 | SI[b10] << 104 | SI[b7] << 96 | SI[b4] << 88 | SI[b1] << 80 | SI[b14] << 72 | SI[b11] << 64 | SI[b8] << 56 | SI[b5] << 48 | SI[b2] << 40 | SI[b15] << 32 | SI[b12] << 24 | SI[b9] << 16 | SI[b6] << 8 | SI[b3])

    return s ^ drk[nr]

  data = b64decode(text.strip())

  prev = int.from_bytes(aes_iv.encode("UTF-8"), "big")

  out = bytearray()
  for i in range(0, len(data), 16):
    block_int = int.from_bytes(data[i:i+16], "big")

    plain = dec_block(block_int)
    out.extend((plain ^ prev).to_bytes(16, "big"))

    prev = block_int

  pl = out[-1]
  if not (1 <= pl <= 16 and out[-pl:] == bytes([pl] * pl)):
    raise ValueError("Bad padding")

  return out[:-pl].decode("UTF-8")

def wraps(wrapped):
  attrs = ('__module__', '__name__', '__qualname__', '__doc__', '__annotations__')

  def decorator(wrapper):
    for attr in attrs:
      try:
        value = getattr(wrapped, attr)

        setattr(wrapper, attr, value)
      except AttributeError:
        pass

    wrapper.__wrapped__ = wrapped
    wrapper.__dict__.update(wrapped.__dict__)

    return wrapper

  return decorator

def quick_hash(s):
  # random values
  h0 = 0xA171C834E29D04F7
  h1 = 0x38D92C6B5F1E80A3

  for c in s:
    h0 ^= ord(c)
    h0 = ((h0 << 13) | (h0 >> 51)) & 0xFFFFFFFFFFFFFFFF
    h0 = (h0 * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    h1 ^= h0
    h1 = ((h1 << 29) | (h1 >> 35)) & 0xFFFFFFFFFFFFFFFF
    h1 = (h1 * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF

  h0 ^= len(s)

  # mixing constants from splitmix64
  h0 = (h0 ^ (h0 >> 30)) * 0xBF58476D1CE4E5B9 & 0xFFFFFFFFFFFFFFFF
  h1 = (h1 ^ (h1 >> 27)) * 0x94D049BB133111EB & 0xFFFFFFFFFFFFFFFF

  return (h1 << 64) | h0

CACHE_MAX_ENTRIES = 256

_ENCRYPT_CACHE2 = {}

def cache_encrypt2(func):
  @wraps(func)
  def wrapper(*args, **kwargs):
    if NO_ENCRYPTION_CACHE:
      return func(*args, **kwargs)

    # key on every argument (text and key material), not just the text
    h = quick_hash("\0".join(str(a) for a in args))

    if h in _ENCRYPT_CACHE2:
      return _ENCRYPT_CACHE2[h]

    res = func(*args, **kwargs)

    # keep memory bounded: responses that never repeat (e.g. speed monitor) would grow it forever
    if len(_ENCRYPT_CACHE2) >= CACHE_MAX_ENTRIES:
      _ENCRYPT_CACHE2.clear()

    _ENCRYPT_CACHE2[h] = res

    return res
  return wrapper

@cache_encrypt2
def gdpr_rsa_encrypt(text, n_hex, e_hex):
  return rsa_encrypt(text, n_hex, e_hex)

_ENCRYPT_CACHE = {}

def cache_encrypt(func):
  @wraps(func)
  def wrapper(*args, **kwargs):
    if NO_ENCRYPTION_CACHE:
      return func(*args, **kwargs)

    # key on every argument (text and key material), not just the text
    h = quick_hash("\0".join(str(a) for a in args))

    if h in _ENCRYPT_CACHE:
      return _ENCRYPT_CACHE[h]

    res = func(*args, **kwargs)

    # keep memory bounded: responses that never repeat (e.g. speed monitor) would grow it forever
    if len(_ENCRYPT_CACHE) >= CACHE_MAX_ENTRIES:
      _ENCRYPT_CACHE.clear()

    _ENCRYPT_CACHE[h] = res

    return res
  return wrapper

@cache_encrypt
def gdpr_encrypt(text, aes_key, aes_iv):
  return aes_encrypt(text, aes_key, aes_iv)

_DECRYPT_CACHE = {}

def cache_decrypt(func):
  @wraps(func)
  def wrapper(*args, **kwargs):
    if NO_ENCRYPTION_CACHE:
      return func(*args, **kwargs)

    # key on every argument (text and key material), not just the text
    h = quick_hash("\0".join(str(a) for a in args))

    if h in _DECRYPT_CACHE:
      return _DECRYPT_CACHE[h]

    res = func(*args, **kwargs)

    # keep memory bounded: responses that never repeat (e.g. speed monitor) would grow it forever
    if len(_DECRYPT_CACHE) >= CACHE_MAX_ENTRIES:
      _DECRYPT_CACHE.clear()

    _DECRYPT_CACHE[h] = res

    return res
  return wrapper

@cache_decrypt
def gdpr_decrypt(text, aes_key, aes_iv):
  return aes_decrypt(text, aes_key, aes_iv)

def parse_lines(text):
  return [l.strip() for l in text.splitlines() if l.strip()]

def get_default_headers():
  return {
    "Content-Type": "text/plain;charset=UTF-8",
    "Referer": f"{ROUTER}"
  }

def socket_retrieve(method, url, body=None):
  HTTP_PROTOCOL = "http://"

  if url.startswith(HTTP_PROTOCOL):
    url = url.replace(HTTP_PROTOCOL, "", 1)
  else:
    raise ConnectionError("Unsupported protocol")

  host, _, path = url.partition("/")
  path = "/" + path
  port = 80

  sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  sock.settimeout(CONNECTION_TIMEOUT)

  sock.connect((host, port))

  lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Connection: close"]

  if body:
    if isinstance(body, str):
      body = body.encode("UTF-8")

    lines.append(f"Content-Length: {len(body)}")

  for key, val in get_default_headers().items():
    lines.append(f"{key}: {val}")

  lines.append("")
  lines.append("")

  raw_request = "\r\n".join(lines).encode("UTF-8")
  if body:
    raw_request += body

  sock.sendall(raw_request)

  chunks = []
  while True:
    try:
      chunk = sock.recv(8192)

      if not chunk:
        break

      chunks.append(chunk)
    except socket.timeout:
      break

  sock.close()

  raw = b"".join(chunks)
  head, _, resp = raw.partition(b"\r\n\r\n")
  status = head.decode("UTF-8").split("\r\n")[0]
  status_code = int(status.split(" ", 2)[1])

  return status_code, resp.decode("UTF-8")

def socket_get(path):
  return socket_retrieve("GET", f"{ROUTER}{path}")

def socket_post(path, body):
  return socket_retrieve("POST", f"{ROUTER}{path}", body)

def get(path):
  exc = None
  for _ in range(CONNECTION_ATTEMPTS):
    try:
      return socket_get(path)
    except KeyboardInterrupt:
      raise
    except Exception as e:
      exc = e

  raise exc or ConnectionError

def post(path, body=""):
  exc = None
  for _ in range(CONNECTION_ATTEMPTS):
    try:
      return socket_post(path, body)
    except KeyboardInterrupt:
      raise
    except Exception as e:
      exc = e

  raise exc or ConnectionError

def send_request(token, blocks, gdpr_ctx=None, code=2):
  if gdpr_ctx:
    k, iv, nn, ee, seq = gdpr_ctx
    return gdpr_read(token, blocks, k, iv, nn, ee, seq, code=code)
  _, resp = post(f"/?code={code}&asyn={0 if code == 0 else 1}&id={token}", blocks)
  return resp

def gdpr_read(token, blocks, aes_key, aes_iv, nn, ee, seq, code=2):
  data = gdpr_encrypt(blocks, aes_key, aes_iv)
  sign_plain = f"k={aes_key}&i={aes_iv}&s={seq + len(data)}"
  sign = ""
  for i in range(0, len(sign_plain), 53):
    sign += gdpr_rsa_encrypt(sign_plain[i:i + 53], nn, ee)
  body = f"sign={sign}\r\ndata={data}"
  _, resp = post(f"/?code={code}&asyn={0 if code == 0 else 1}&id={token}", body)
  return gdpr_decrypt(resp, aes_key, aes_iv)

def send_chgpwd_request(token, auth, data, gdpr_ctx=None):
  if gdpr_ctx:
    k, iv, nn, ee, seq = gdpr_ctx
    return gdpr_chgpwd_read(token, auth, data, k, iv, nn, ee, seq)

  r_code, resp = post(f"/?code=10&asyn=0&auth={auth}&id={token}", data)
  return r_code

def gdpr_chgpwd_read(token, auth, data, aes_key, aes_iv, nn, ee, seq):
  data = gdpr_encrypt(data, aes_key, aes_iv)
  sign_plain = f"k={aes_key}&i={aes_iv}&s={seq + len(data)}"
  sign = ""
  for i in range(0, len(sign_plain), 53):
    sign += gdpr_rsa_encrypt(sign_plain[i:i + 53], nn, ee)
  body = f"sign={sign}\r\ndata={data}"
  r_code, resp = post(f"/?code=10&asyn=0&auth={auth}&id={token}", body)
  return r_code

def is_success(body):
  return parse_lines(body)[0] == "00000"

def parse_field(lines, prefix, as_int=False, decode=False):
  p = f"{prefix} "

  for line in lines:
    stripped = line.strip()

    if stripped.startswith(p):
      val = stripped[len(p):].strip()

      if as_int:
        return int(val)

      if decode:
        return url_decode(val)

      return val

  return 0 if as_int else ""

def parse_fields(lines, fields):
  ret = [0 if field[1] else "" for field in fields]

  for line in lines:
    if all(ret):
      break

    stripped = line.strip()

    for i, (prefix, as_int, decode) in enumerate(fields[:]):
      if ret[i]:
        continue

      p = f"{prefix} "

      if stripped.startswith(p):
        val = stripped[len(p):].strip()

        if as_int:
          ret[i] = int(val)

          break

        if decode:
          ret[i] = url_decode(val)

          break

        ret[i] = val

        break

  return ret

def prompt_choice(valid, label=""):
  while True:
    raw = input(label).strip().lower()

    if raw in valid:
      return raw

    print("\nUnknown command\n")

  return None

def prompt_device_index(count, label="Which device? ([Q]=Quit): "):
  while True:
    raw = input(label, end_char="\n", allowed="0123456789").strip().lower()
    valid = [str(n) for n in range(1, count + 1)]

    if raw in valid:
      return int(raw) - 1

    if raw != "q":
      print("\nNo such device\n")

      continue

    return -1

def is_mac_randomized(mac):
  mac = mac.lower()

  octet = mac.split("-")[0]
  hex_dig = octet[1]

  return hex_dig in ["2", "6", "a", "e"]

def get_device_manufacturer(mac):
  if oui_parsing_task:
    oui_parsing_task.result()

  mac = mac.lower()
  oui = "".join(mac.split("-")[:3])

  return OUI_LOOKUP.get(oui)

def print_device(device, index=None):
  prefix = f"{index}] " if index is not None else ""
  print(f"{prefix}{device[1]}")
  print(f"  Status: {'online' if device[3] else 'offline'}")
  print(f"  Blocked: {'YES' if device[5] else 'NO'}")
  print(f"  IP: {device[0]}")
  print(f"  Connection: {CONNECTION_TYPES[device[2]]}")
  print(f"  MAC: {device[4].upper()}")

  if is_mac_randomized(device[4]):
    print("  [randomized]")
  else:
    manufacturer = get_device_manufacturer(device[4])

    if manufacturer:
      print(f"  [{color_ip_provider(manufacturer)}]")

def cmd_reboot(token, gdpr_ctx):
  reboot_time = 30
  data = send_request(token, "85|1,0,0", gdpr_ctx)
  val = parse_field(data.splitlines(), "rebootTime", as_int=True)

  if val > 0:
    reboot_time = val

  post(f"/?code=6&asyn=0&id={token}")

  print()

  steps = terminal_width() - 8
  for i in range(steps + 1):
    progress = min(i * 100 // steps, 99)
    filled = "█" * i + "░" * (steps - i)
    print(f"\r[{filled}] {progress:3d}%", end="", flush=True)

    if i < steps:
      time.sleep(reboot_time / steps)

  print("\033[2K\rReboot complete")

def cmd_led(token, gdpr_ctx):
  while True:
    print()
    print_divider()

    led = send_request(token, "64|1,0,0", gdpr_ctx)
    led_enabled = parse_field(led.splitlines(), "enable", as_int=True)
    print(f"LEDs: {'enabled' if led_enabled else 'disabled'}")

    print_divider()
    print()

    act = prompt_choice(["s", "q"], f"Command? ([S]={'Turn off' if led_enabled else 'Turn on'} [Q]=Quit): ")

    if act == "s":
      new_val = led_enabled ^ 1
      body = send_request(token, f"id 64|1,0,0\nenable {new_val}", gdpr_ctx, code=1)

      if not is_success(body):
        print("\nOperation failed")
    elif act == "q":
      break

def start_wps_pushbtn(token, gdpr_ctx):
  body = send_request(
    token,
    "wlan pushWpsButton",
    gdpr_ctx, code=0,
  )

  return is_success(body)

def send_wps_pin(token, pin, gdpr_ctx):
  body = send_request(
    token,
    f"wlan wps_pin {pin}",
    gdpr_ctx, code=0,
  )

  return is_success(body)

def parse_wps_status(body):
  lines = parse_lines(body)

  timeout = 0; status = 5; mac = "00-00-00-00-00-00"

  if len(lines) < 2 or lines[1].strip() == "":
    return timeout, status, mac

  splits = lines[1].split()
  if len(splits) > 0:
    timeout = int(splits[0])
  if len(splits) > 1:
    status = int(splits[1])
  if len(splits) > 2:
    mac = " ".join(splits[2:])

  return timeout, status, mac

def poll_wps_status(token, timeout, gdpr_ctx):
  print()

  steps = terminal_width() - 7
  for i in range(steps + 1):
    try:
      body = send_request(
        token,
        "wlan wps_status",
        gdpr_ctx, code=0,
      )

      timeout, status, mac = parse_wps_status(body)

      if status == 2:
        print(f"\nSuccessfully connected: {mac}")

        return
      elif status in [0, 3]:
        print("\nError happened")

        return
      elif status == 4:
        print("\nMultiple devices tried to connect")

        return

      progress = i * 100 // steps
      filled = "█" * (steps - i) + "░" * i
      print(f"\r[{filled}]", end="", flush=True)

      if i < steps:
        time.sleep(timeout // steps)
    except KeyboardInterrupt:
      if cancel_wps(token, gdpr_ctx):
        print("\r", end="", flush=True)

        print("Operation cancelled")
      else:
        print("\r", end="", flush=True)

        print("Operation failed")

      return

  print("\nTimeout expired")

def is_wps_pin_valid(pin):
  return len(pin) == 8 and pin.isdigit()

def prompt_wps_pin():
  while True:
    print()

    pin = input("Client's PIN ([Q]=Quit): ", end_char="\n", allowed="0123456789").strip().lower()

    if pin == "q":
      break
    else:
      if is_wps_pin_valid(pin):
        return pin
      else:
        print("\nInvalid PIN")

  return None

def generate_wps_pin(token, gdpr_ctx):
  body = send_request(
    token,
    "wlan generate_pin",
    gdpr_ctx, code=0,
  )

  new_pin = parse_wps_pin(body)

  return new_pin

def reset_wps_pin(token, gdpr_ctx):
  body = send_request(
    token,
    "wlan reset_pin",
    gdpr_ctx, code=0,
  )

  new_pin = parse_wps_pin(body)

  return new_pin

def parse_wps_pin(body):
  lines = parse_lines(body)

  pin = 0

  if len(lines) < 2 or lines[1].strip() == "":
    return str(pin)

  splits = lines[1].split()
  if len(splits) > 0:
    pin = int(splits[0])

  return str(pin)

def cancel_wps(token, gdpr_ctx):
  body = send_request(
    token,
    "wlan wps_cancel",
    gdpr_ctx, code=0,
  )

  return is_success(body)

def cmd_wps(token, gdpr_ctx):
  cancel_wps(token, gdpr_ctx)

  while True:
    print()
    print_divider()

    w24 = parse_wlan_band(send_request(token, "32|1,0,0#33|1,1,0", gdpr_ctx))
    w5 = parse_wlan_band(send_request(token, "32|2,0,0#33|2,1,0", gdpr_ctx))

    w24_enabled = w24["enabled"]
    w5_enabled = w5["enabled"]

    wps_enabled = 1

    if w24_enabled:
      w24_wps = send_request(token, "33|1,1,0", gdpr_ctx)
      w24_wps_enabled = parse_field(w24_wps.splitlines(), "bEnabled", as_int=True)

      wps_enabled &= w24_wps_enabled

    if w5_enabled:
      w5_wps = send_request(token, "33|2,1,0", gdpr_ctx)
      w5_wps_enabled = parse_field(w5_wps.splitlines(), "bEnabled", as_int=True)

      wps_enabled &= w5_wps_enabled

    print(f"WPS: {'enabled' if wps_enabled else 'disabled'}")

    print_divider()
    print()

    act = prompt_choice(["s", "b", "p", "q"], f"Command? ([S]={'Turn off' if wps_enabled else 'Turn on'} [B]=Push button [P]=PIN [Q]=Quit): ")

    if act == "s":
      new_val = wps_enabled ^ 1

      if new_val:
        if not w24["visible"] or w24["auth_type"] != 3 or w24["encrypt_type"] == 2:
          print("WPS cannot be enabled")

          continue

      if w24_enabled:
        body = send_request(token, f"id 33|1,1,0\nbEnabled {new_val}", gdpr_ctx, code=1)

        if is_success(body):
          pass
        else:
          print("\nOperation failed")

          break

      if w5_enabled:
        body = send_request(token, f"id 33|2,1,0\nbEnabled {new_val}", gdpr_ctx, code=1)

        if is_success(body):
          pass
        else:
          print("\nOperation failed")

          break
    elif act == "b":
      if not wps_enabled:
        print("WPS should be enabled")

        continue

      success = start_wps_pushbtn(token, gdpr_ctx)

      if success:
        poll_wps_status(token, 120, gdpr_ctx)
      else:
        print("\nOperation failed")
    elif act == "p":
      while True:
        print()

        act = prompt_choice(["c", "s", "q"], "Which side? ([C]=Client [S]=Server [Q]=Quit): ")

        if act == "c":
          pin = prompt_wps_pin()

          if pin is None:
            continue

          success = send_wps_pin(token, pin, gdpr_ctx)

          if success:
            poll_wps_status(token, 120, gdpr_ctx)
          else:
            print("\nOperation failed")
        elif act == "s":
          while True:
            print(f"\nServer's PIN: {w24['pin']}\n")

            act = prompt_choice(["s", "g", "r", "q"], "Command? ([S]=Status [G]=Generate new PIN [R]=Reset to default PIN [Q]=Quit): ")

            if act == "s":
              poll_wps_status(token, 120, gdpr_ctx)
            elif act == "g":
              new_pin = generate_wps_pin(token, gdpr_ctx)

              if is_wps_pin_valid(new_pin):
                w24["pin"] = new_pin
                w5["pin"] = new_pin
              else:
                print("\nOperation failed")
            elif act == "r":
              new_pin = reset_wps_pin(token, gdpr_ctx)

              if is_wps_pin_valid(new_pin):
                w24["pin"] = new_pin
                w5["pin"] = new_pin
              else:
                print("\nOperation failed")
            elif act == "q":
              break
        elif act == "q":
          break
    elif act == "q":
      break

def cmd_upnp(token, gdpr_ctx):
  while True:
    print()
    print_divider()

    napt_igd = send_request(token, "19|1,0,0", gdpr_ctx)
    upnp_enabled = parse_field(napt_igd.splitlines(), "igdEnable", as_int=True)
    print(f"UPnP: {'enabled' if upnp_enabled else 'disabled'}")

    print_divider()
    print()

    act = prompt_choice(["s", "q"], f"Command? ([S]={'Turn off' if upnp_enabled else 'Turn on'} [Q]=Quit): ")

    if act == "s":
      new_val = upnp_enabled ^ 1
      body = send_request(token, f"id 19|1,0,0\nigdEnable {new_val}", gdpr_ctx, code=1)

      if is_success(body):
        pass
      else:
        print("\nOperation failed")
    elif act == "q":
      break

def format_speed(bps):
  bps = int(bps)
  if bps >= 1073741824:
    return f"{bps/1073741824:.1f} GB/s"
  elif bps >= 1048576:
    return f"{bps/1048576:.1f} MB/s"
  elif bps >= 1024:
    return f"{bps/1024:.1f} KB/s"
  else:
    return f"{bps} B/s"

def cmd_speed(token, gdpr_ctx):
  print()

  while True:
    try:
      print_divider()

      devices = parse_devices(token, gdpr_ctx)

      down = sum(int(d[6]) for d in devices)
      up = sum(int(d[7]) for d in devices)

      print(f"Down-speed: {format_speed(down)}")
      print(f"Up-speed: {format_speed(up)}")

      print_divider()
      print()

      time.sleep(1.5)
    except KeyboardInterrupt:
      print("\rOperation cancelled", end="", flush=True)

      break

def itime():
  return int(time.time())

def cmd_log(token, gdpr_ctx):
  now = itime()
  log = send_request(token, "2|1,0,0", gdpr_ctx)
  lines = log.splitlines()
  msg_num = parse_field(lines, "num", as_int=True)

  fields = [item for i in range(msg_num) for item in [(f"msg {i}", False, True), (f"level {i}", True, False), (f"days {i}", True, False), (f"hours {i}", True, False), (f"mins {i}", True, False), (f"secs {i}", True, False)]]
  ret = parse_fields(lines, fields)

  messages = []
  for i in range(0, msg_num * 6, 6):
    msg = ret[i]
    if not msg.strip():
      continue

    messages.append({
      "level": ret[i + 1],
      "msg": msg,
      "days": ret[i + 2],
      "hours": ret[i + 3],
      "mins": ret[i + 4],
      "secs": ret[i + 5],
    })

  print()
  print_divider()

  if not messages:
    print("No messages")
  else:
    for m in reversed(messages):
      dt = now - (m["days"] * 24 * 60 * 60 + m["hours"] * 60 * 60 + m["mins"] * 60 + m["secs"])
      print(f"[{time.strftime('%d.%m.%y %H:%M:%S', time.localtime(dt))}] {LOG_LEVELS[m['level']]} {m['msg']}")

  print_divider()

  while True:
    print()

    act = prompt_choice(["q"], "Command? ([Q]=Quit): ")

    if act == "q":
      break

def validate_admin_password(pwd):
  if len(pwd) < 6 or len(pwd) > 32:
    return False

  if not (pwd and min(pwd) >= "\x21" and max(pwd) <= "\x7e"):
    return False

  pwd_set = set(pwd)

  has_letter = not pwd_set.isdisjoint(set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"))
  has_digit = not pwd_set.isdisjoint(set("0123456789"))
  has_symbol = not pwd_set.isdisjoint(set("`~!@#$%^&*()-=_+[]{};:\'\"\\|/?.,<>"))

  if sum([has_letter, has_digit, has_symbol]) < 2:
    return False

  return True

def cmd_admin_password(token, gdpr_ctx):
  while True:
    print()

    try:
      new_pwd = input(f"New admin password: ", end_char="\n")
    except KeyboardInterrupt:
      return 0

    if not validate_admin_password(new_pwd):
      print("\nPassword should:\n - be between 6 and 32 symbols long\n - include only ASCII characters\n - contain at least 1 digit or special symbol")

      continue

    auth = su_encrypt(PASSWORD)
    auth = js_encode(auth)
    data = su_encrypt(new_pwd)

    code = send_chgpwd_request(token, auth, data, gdpr_ctx)

    if code != 200:
      print("\nOperation failed")

      continue

    print(f"Admin password changed")

    return 1

def parse_devices(token, gdpr_ctx):
  info = send_request(token, "13|1,0,0", gdpr_ctx)
  lines = info.splitlines()
  num = 138

  '''
  try:
    first = next([line for line in lines if "0.0.0.0" in line], None)
    num = int(first.split()[1])
  except:
    pass
  '''

  fields = [item for i in range(num) for item
in [(f"ip {i}", False, False), (f"name {i}", False, True), (f"type {i}", True, False), (f"online {i}", True, False), (f"mac {i}", False, False), (f"blocked {i}", True, False), (f"down {i}", True, False), (f"up {i}", True, False)]]
  ret = parse_fields(lines, fields)

  devices = []
  for i in range(0, num * 8, 8):
    ip = ret[i] or "0.0.0.0"

    if ip == "0.0.0.0":
      break

    devices.append([
      ip,
      ret[i + 1],
      ret[i + 2],
      ret[i + 3],
      ret[i + 4],
      ret[i + 5],
      ret[i + 6],
      ret[i + 7]
    ])

  return devices

def enable_access_control(token, gdpr_ctx):
  body = send_request(token, "advanced bm -enable", gdpr_ctx, code=0)
  return is_success(body)

def disable_access_control(token, gdpr_ctx):
  body = send_request(token, "advanced bm -disable", gdpr_ctx, code=0)
  return is_success(body)

def set_blacklist_mode(token, gdpr_ctx):
  body = send_request(token, "advanced bm -list black", gdpr_ctx, code=0)
  return is_success(body)

def add_to_blacklist(token, gdpr_ctx, name, mac):
  name_enc = js_encode(name)
  body = send_request(
    token,
    f"advanced bm -add list:black name:{name_enc} mac:{mac}",
    gdpr_ctx, code=0,
  )
  return is_success(body)

def remove_from_blacklist(token, gdpr_ctx, mac):
  body = send_request(
    token,
    f"advanced bm rule -del list:black mac:{mac}",
    gdpr_ctx, code=0,
  )
  return is_success(body)

def ensure_blacklist_ac(token, gdpr_ctx):
  ac_info = send_request(token, "58|1,0,0", gdpr_ctx)

  fields = [("ctrlEnable", True, False), ("isWhitelist", True, False)]
  ret = parse_fields(ac_info.splitlines(), fields)
  ac_enabled = ret[0]
  ac_whitelist = ret[1]

  if not ac_enabled:
    if not enable_access_control(token, gdpr_ctx):
      return False

  if ac_whitelist:
    return False

  if not set_blacklist_mode(token, gdpr_ctx):
    return False

  return True

def block_device(token, gdpr_ctx, device):
  if not ensure_blacklist_ac(token, gdpr_ctx):
    print("\nOperation failed")

    return

  if not add_to_blacklist(token, gdpr_ctx, device[1], device[4]):
    print("\nOperation failed")

    return

  device[5] = 1

  print(f"\n{device[1]} blocked")

def device_submenu(token, gdpr_ctx, device):
  while True:
    print()

    act = prompt_choice(["b", "q"], "Command? ([B]=Block [Q]=Quit): ")

    if act == "b":
      block_device(token, gdpr_ctx, device)

      break
    elif act == "q":
      break

def cmd_devices(token, gdpr_ctx):
  while True:
    print()
    print_divider()

    devices = parse_devices(token, gdpr_ctx)

    if not devices:
      print("No connected devices")

      return

    print("Connected devices")

    for i, dev in enumerate(devices):
      if i > 0:
        print()

      print_device(dev, index=i + 1)

    print_divider()

    while True:
      print()

      idx = prompt_device_index(len(devices))

      if idx is None:
        continue

      if idx == -1:
        break

      print()

      print_device(devices[idx])
      device_submenu(token, gdpr_ctx, devices[idx])

      break

    if idx == -1:
      break

def parse_blacklisted(token, gdpr_ctx):
  info = send_request(token, "73|1,0,0", gdpr_ctx)
  lines = info.splitlines()
  num = 64

  '''
  try:
    first = next([line for line in lines if "00-00-00-00-00-00" in line], None)
    num = int(first.split()[1])
  except:
    pass
  '''

  fields = [item for i in range(num) for item
in [(f"mac {i}", False, False), (f"devName {i}", False, True)]]
  ret = parse_fields(lines, fields)

  bl = []
  for i in range(0, num * 2, 2):
    mac = ret[i] or "00-00-00-00-00-00"

    if mac == "00-00-00-00-00-00":
      break

    bl.append([
      ret[i + 1],
      mac,
    ])

  return bl

def ac_unblock(token, gdpr_ctx, bl_devices):
  idx = prompt_device_index(len(bl_devices))

  if idx is None:
    print("Unknown command")

    return

  print()

  if not remove_from_blacklist(token, gdpr_ctx, bl_devices[idx][1]):
    print("Operation failed")

    return

  print(f"{bl_devices[idx][0]} unblocked")

def ac_toggle(token, gdpr_ctx, ac_enabled):
  print()

  if ac_enabled:
    if not disable_access_control(token, gdpr_ctx):
      print("Operation failed")

      return ac_enabled

    print("Access control disabled")

    return 0

  if not enable_access_control(token, gdpr_ctx):
    print("Operation failed")

    return ac_enabled

  print("Access control enabled")

  if not set_blacklist_mode(token, gdpr_ctx):
    print("Failed to set blacklist mode")

    return 1

  print("Access control set to blacklist")

  return 1

def cmd_access_control(token, gdpr_ctx):
  while True:
    print()
    print_divider()

    ac_info = send_request(token, "58|1,0,0", gdpr_ctx)
    ac_enabled = parse_field(ac_info.splitlines(), "ctrlEnable", as_int=True)
    bl_devices = parse_blacklisted(token, gdpr_ctx)

    print("Access control")
    print(f"Status: {'enabled' if ac_enabled else 'disabled'}\n")

    if bl_devices:
      print("Blacklisted devices")

      for i, dev in enumerate(bl_devices):
        if i > 0:
          print()

        print(f"{i + 1}] {dev[0]}")
        print(f"  MAC: {dev[1].upper()}")

        if is_mac_randomized(dev[1]):
          print("  [randomized]")
        else:
          manufacturer = get_device_manufacturer(dev[1])
          if manufacturer:
            print(f"  [{color_ip_provider(manufacturer)}]")
    else:
      print("No blacklisted devices")

    print_divider()
    print()

    act = prompt_choice(["s", "u", "q"], f"Command? ([S]={'Turn off' if ac_enabled else 'Turn on'} [U]=Unblock [Q]=Quit): ")

    if act == "u":
      ac_unblock(token, gdpr_ctx, bl_devices)
      bl_devices = parse_blacklisted(token, gdpr_ctx)
    elif act == "s":
      ac_enabled = ac_toggle(token, gdpr_ctx, ac_enabled)
    elif act == "q":
      break

def parse_wlan_band(info):
  fields = [("bEnabled", True, False), ("cSsid", False, True), ("cPskSecret", False, True), ("cUsrPIN", False, True), ("bBcastSsid", True, False), ("uAuthType", True, False), ("uPSKEncryptType", True, False)]
  ret = parse_fields(info.splitlines(), fields)
  return {
    "enabled": ret[0],
    "ssid": ret[1],
    "pwd": ret[2],
    "pin": ret[3],
    "visible": ret[4],
    "auth_type": ret[5],
    "encrypt_type": ret[6]
  }

def print_band(label, band):
  print(label)
  print(f"  SSID: {band['ssid']}")
  print(f"  Status: {'active' if band['enabled'] else 'inactive'}")
  print(f"  Password: {'*' * len(band['pwd'])}")

def wlan_show_password(band):
  print(f"{band['ssid']}: {band['pwd']}")

def escape_wifi_connection_value(val):
  for ch in ["\\", ";", ",", ":", "\""]:
    val = val.replace(ch, f"\\{ch}")

  return val

def make_qrcode(data):
  # error correction level is M by default

  E, L = [0] * 512, [0] * 256

  x = 1
  for i in range(255):
    E[i] = x
    L[x] = i

    x <<= 1

    if x & 256:
      x ^= 0x11D

  for i in range(255, 512):
    E[i] = E[i - 255]

  def gf_mul(a, b):
    return 0 if a == 0 or b == 0 else E[L[a] + L[b]]

  def rs_encode(data, n):
    g = [1]
    for i in range(n):
      ng = [0] * (len(g) + 1)

      for j, v in enumerate(g):
        ng[j] ^= v
        ng[j + 1] ^= gf_mul(v, E[i])

      g = ng

    rem = list(data) + [0] * n
    for i in range(len(data)):
      c = rem[i]
      if c:
        for j, v in enumerate(g):
          rem[i + j] ^= gf_mul(v, c)

    return rem[len(data):]

  raw = data.encode("UTF-8")

  vt = {1: (10, 16, 1), 2: (16, 28, 1), 3: (26, 44, 1), 4: (18, 32, 2)}
  ver = next(v for v in range(1, 5) if 4 + 8 + len(raw) * 8 <= vt[v][1] * vt[v][2] * 8)
  ec_per_block, data_per_block, num_blocks = vt[ver]
  total_data = data_per_block * num_blocks
  size = 17 + ver * 4

  bits = []
  def push(val, n):
    for i in range(n - 1, -1, -1):
      bits.append((val >> i) & 1)

  push(0b0100, 4)
  push(len(raw), 8)

  for b in raw:
    push(b, 8)

  push(0, min(4, total_data * 8 - len(bits)))

  while len(bits) % 8:
    bits.append(0)

  pad, pi = [0xEC, 0x11], 0
  while len(bits) < total_data * 8:
    push(pad[pi], 8)
    pi ^= 1

  data_cw = [int("".join(str(b) for b in bits[i:i+8]), 2) for i in range(0, len(bits), 8)]

  blocks_d, blocks_e = [], []
  for bi in range(num_blocks):
    block = data_cw[bi * data_per_block:(bi + 1) * data_per_block]
    blocks_d.append(block)
    blocks_e.append(rs_encode(block, ec_per_block))

  cw = []
  for i in range(data_per_block):
    for bi in range(num_blocks):
      cw.append(blocks_d[bi][i])

  for i in range(ec_per_block):
    for bi in range(num_blocks):
      cw.append(blocks_e[bi][i])

  M = [[0] * size for _ in range(size)]
  R = [[False] * size for _ in range(size)]

  def put(r, c, v):
    M[r][c] = 1 if v else 0
    R[r][c] = True

  for fr, fc in [(0, 0), (0, size - 7), (size - 7, 0)]:
    for r in range(-1, 8):
      for c in range(-1, 8):
        rr, cc = fr + r, fc + c
        if 0 <= rr < size and 0 <= cc < size:
          put(rr, cc, 0 <= r <= 6 and 0 <= c <= 6 and (r in (0, 6) or c in (0, 6) or (2 <= r <= 4 and 2 <= c <= 4)))

  for ar in {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26]}[ver]:
    for ac in {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26]}[ver]:
      if not R[ar][ac]:
        for dr in range(-2, 3):
          for dc in range(-2, 3):
            put(ar + dr, ac + dc, abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0))

  for i in range(8, size - 8):
    if not R[6][i]:
      put(6, i, i % 2 == 0)

    if not R[i][6]:
      put(i, 6, i % 2 == 0)

  for i in range(9):
    R[8][i] = R[i][8] = True

    if i < 8:
      R[8][size - 1 - i] = R[size - 1 - i][8] = True

  M[size - 8][8] = 1
  R[size - 8][8] = True

  db = []
  for c2 in cw:
    for i in range(7, -1, -1):
      db.append((c2 >> i) & 1)

  di, col, up = 0, size - 1, True
  while col >= 0:
    if col == 6:
      col -= 1

      continue

    for row in (range(size - 1, -1, -1) if up else range(size)):
      for d in (0, -1):
        cc = col + d

        if 0 <= cc and not R[row][cc]:
          M[row][cc] = db[di] if di < len(db) else 0

          di += 1

    col -= 2; up = not up

  masks = [
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: r * c % 2 + r * c % 3 == 0,
    lambda r, c: (r * c % 2 + r * c % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0
  ]
  fmt = [0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0]

  def apply_fmt(T, mi):
    fb = [(fmt[mi] >> i) & 1 for i in range(15)]
    H = [(8, size - 1 - i) for i in range(8)] + [(8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0)]
    V = [(j, 8) for j in [0, 1, 2, 3, 4, 5, 7, 8]] + [(size - 7 + j, 8) for j in range(7)]

    for i, b in enumerate(fb):
      T[H[i][0]][H[i][1]] = b
      T[V[i][0]][V[i][1]] = b

  best, best_s = None, float("inf")
  for mi in range(8):
    T = [row[:] for row in M]
    for r in range(size):
      for c in range(size):
        if not R[r][c] and masks[mi](r, c):
          T[r][c] ^= 1

    apply_fmt(T, mi)

    s = 0
    for r in range(size):
      cnt = 1
      for c in range(1, size):
        if T[r][c] == T[r][c - 1]:
          cnt += 1
        else:
          if cnt >= 5:
            s += cnt - 2

          cnt = 1

      if cnt >= 5:
        s += cnt - 2

    for c in range(size):
      cnt = 1
      for r in range(1, size):
        if T[r][c] == T[r - 1][c]:
          cnt += 1
        else:
          if cnt >= 5:
            s += cnt - 2

          cnt = 1

      if cnt >= 5:
        s += cnt - 2

    for r in range(size - 1):
      for c in range(size - 1):
        if T[r][c] == T[r][c + 1] == T[r + 1][c] == T[r + 1][c + 1]:
          s += 3

    if s < best_s:
      best, best_s = T, s

  ret = []

  g = lambda r, c: best[r][c] if 0 <= r < size and 0 <= c < size else 0
  for r in range(-1, size + 1, 2):
    ret.append("".join(
      " \u2584\u2580\u2588"[(1 - g(r, c)) * 2 + (1 - g(r + 1, c))] for c in range(-1, size + 1)
    ))

  return "\n".join(ret)

def wlan_show_qrcode(band):
  ssid = band["ssid"]
  ssid_esc = escape_wifi_connection_value(ssid)
  pwd = band["pwd"]
  pwd_esc = escape_wifi_connection_value(pwd)
  auth_type = band["auth_type"]
  visible = band["visible"]
  hidden = str(bool(visible ^ 1)).lower()

  if auth_type == 0:
    conn_str = f"WIFI:T:nopass;S:{ssid_esc};P:;H:{hidden};"
  elif auth_type == 1:
    conn_str = f"WIFI:T:WEP;S:{ssid_esc};P:{pwd_esc};H:{hidden};"
  else:
    conn_str = f"WIFI:T:WPA;S:{ssid_esc};P:{pwd_esc};H:{hidden};"

  print()

  qr_code = make_qrcode(conn_str)

  tw = terminal_width()
  for line in qr_code.splitlines():
    print(line.center(tw))

def wlan_switch(token, gdpr_ctx, band, band_id, label):
  new_val = band["enabled"] ^ 1
  body = send_request(token, f"id 32|{band_id},0,0\nbEnabled {new_val}", gdpr_ctx, code=1)

  if not is_success(body):
    print("\nOperation failed")

    return

  band["enabled"] = new_val
  print(f"{label} network {'enabled' if new_val else 'disabled'}")

def validate_wlan_password(pwd):
  if not 8 <= len(pwd) <= 63:
    return False

  allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789`~!@#$%^&*()-=_+[]{};:\'\"\\|/?\n.,<> ")
  return not (set(pwd) - allowed)

def wlan_change_password(token, gdpr_ctx, band, band_id, label):
  try:
    new_pwd = input(f"New {label} network password: ", end_char="\n")
  except KeyboardInterrupt:
    return

  if not validate_wlan_password(new_pwd):
    print("\nPassword should:\n - be between 8 and 63 symbols long\n - include only ASCII characters")

    return

  new_pwd_enc = js_encode(new_pwd)

  body = send_request(token, f"id 33|{band_id},1,0\ncPskSecret {new_pwd_enc}", gdpr_ctx, code=1)

  if not is_success(body):
    print("\nOperation failed")

    return

  band["pwd"] = new_pwd_enc
  print(f"{label} network password changed")

def wlan_submenu(token, gdpr_ctx, band, band_id, label):
  while True:
    print()

    keys = ["a", "b", "c", "d", "q"]
    label = f"Command? ([A]={'Turn off' if band['enabled'] else 'Turn on'} [B]=Show password [C]=Change password [D]=QR-code [Q]=Quit): "

    act = prompt_choice(keys, label)

    print()

    if act == "b":
      wlan_show_password(band)
    elif act == "d":
      wlan_show_qrcode(band)
    elif act == "a":
      wlan_switch(token, gdpr_ctx, band, band_id, label)
    elif act == "c":
      wlan_change_password(token, gdpr_ctx, band, band_id, label)
    elif act == "q":
      break

def cmd_wlan(token, gdpr_ctx):
  while True:
    print()
    print_divider()

    w24 = parse_wlan_band(send_request(token, "32|1,0,0#33|1,1,0", gdpr_ctx))
    w5 = parse_wlan_band(send_request(token, "32|2,0,0#33|2,1,0", gdpr_ctx))
    print_band("2.4GHz", w24)

    print()

    print_band("5GHz", w5)

    print_divider()
    print()

    while True:
      act = prompt_choice(["1", "2", "q"], "Which network? ([1]=2.4GHz [2]=5GHz [Q]=Quit): ")

      if act == "1":
        print("\n2.4GHz network selected")

        wlan_submenu(token, gdpr_ctx, w24, "1", "2.4GHz")
      elif act == "2":
        print("\n5GHz network selected")

        wlan_submenu(token, gdpr_ctx, w5, "2", "5GHz")
      elif act == "q":
        break

    break

_UNICODE_EA_WIDE_RANGES = [
  (0x1100, 0x115F), (0x231A, 0x231B), (0x2329, 0x232A), (0x23E9, 0x23EC),
  (0x23F0, 0x23F0), (0x23F3, 0x23F3), (0x25FD, 0x25FE), (0x2614, 0x2615),
  (0x2648, 0x2653), (0x267F, 0x267F), (0x2693, 0x2693), (0x26A1, 0x26A1),
  (0x26AA, 0x26AB), (0x26BD, 0x26BE), (0x26C4, 0x26C5), (0x26CE, 0x26CE),
  (0x26D4, 0x26D4), (0x26EA, 0x26EA), (0x26F2, 0x26F3), (0x26F5, 0x26F5),
  (0x26FA, 0x26FA), (0x26FD, 0x26FD), (0x2705, 0x2705), (0x270A, 0x270B),
  (0x2728, 0x2728), (0x274C, 0x274C), (0x274E, 0x274E), (0x2753, 0x2755),
  (0x2757, 0x2757), (0x2795, 0x2797), (0x27B0, 0x27B0), (0x27BF, 0x27BF),
  (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55), (0x2E80, 0x2E99),
  (0x2E9B, 0x2EF3), (0x2F00, 0x2FD5), (0x2FF0, 0x2FFB), (0x3000, 0x303E),
  (0x3041, 0x3096), (0x3099, 0x30FF), (0x3105, 0x312F), (0x3131, 0x318E),
  (0x3190, 0x31E3), (0x31F0, 0x321E), (0x3220, 0x3247), (0x3250, 0x4DBF),
  (0x4E00, 0xA48C), (0xA490, 0xA4C6), (0xA960, 0xA97C), (0xAC00, 0xD7A3),
  (0xF900, 0xFAFF), (0xFE10, 0xFE19), (0xFE30, 0xFE52), (0xFE54, 0xFE66),
  (0xFE68, 0xFE6B), (0xFF01, 0xFF60), (0xFFE0, 0xFFE6), (0x16FE0, 0x16FE4),
  (0x16FF0, 0x16FF1), (0x17000, 0x187F7), (0x18800, 0x18CD5), (0x18D00, 0x18D08),
  (0x1AFF0, 0x1AFF3), (0x1AFF5, 0x1AFFB), (0x1AFFD, 0x1AFFE), (0x1B000, 0x1B122),
  (0x1B132, 0x1B132), (0x1B150, 0x1B152), (0x1B155, 0x1B155), (0x1B164, 0x1B167),
  (0x1B170, 0x1B2FB), (0x1F004, 0x1F004), (0x1F0CF, 0x1F0CF), (0x1F18E, 0x1F18E),
  (0x1F191, 0x1F19A), (0x1F200, 0x1F202), (0x1F210, 0x1F23B), (0x1F240, 0x1F248),
  (0x1F250, 0x1F251), (0x1F260, 0x1F265), (0x1F300, 0x1F320), (0x1F32D, 0x1F335),
  (0x1F337, 0x1F37C), (0x1F37E, 0x1F393), (0x1F3A0, 0x1F3CA), (0x1F3CF, 0x1F3D3),
  (0x1F3E0, 0x1F3F0), (0x1F3F4, 0x1F3F4), (0x1F3F8, 0x1F43E), (0x1F440, 0x1F440),
  (0x1F442, 0x1F4FC), (0x1F4FF, 0x1F53D), (0x1F54B, 0x1F54E), (0x1F550, 0x1F567),
  (0x1F57A, 0x1F57A), (0x1F595, 0x1F596), (0x1F5A4, 0x1F5A4), (0x1F5FB, 0x1F64F),
  (0x1F680, 0x1F6C5), (0x1F6CC, 0x1F6CC), (0x1F6D0, 0x1F6D2), (0x1F6D5, 0x1F6D7),
  (0x1F6DC, 0x1F6DF), (0x1F6EB, 0x1F6EC), (0x1F6F4, 0x1F6FC), (0x1F7E0, 0x1F7EB),
  (0x1F7F0, 0x1F7F0), (0x1F90C, 0x1F93A), (0x1F93C, 0x1F945), (0x1F947, 0x1F9FF),
  (0x1FA70, 0x1FA7C), (0x1FA80, 0x1FA88), (0x1FA90, 0x1FABD), (0x1FABF, 0x1FAC5),
  (0x1FACE, 0x1FADB), (0x1FAE0, 0x1FAE8), (0x1FAF0, 0x1FAF8), (0x20000, 0x2FFFD),
  (0x30000, 0x3FFFD)
]

def is_east_asian_wide(ch):
  cp = ord(ch)

  lo = 0
  hi = len(_UNICODE_EA_WIDE_RANGES) - 1
  while lo <= hi:
    mid = (lo + hi) // 2
    s, e = _UNICODE_EA_WIDE_RANGES[mid]

    if cp < s:
      hi = mid - 1
    elif cp > e:
      lo = mid + 1
    else:
      return True

  return False

def strip_ansi(s):
  if "\x1b" not in s:
    return s

  chunks = s.split("\x1b")
  parts = [chunks[0]]

  for chunk in chunks[1:]:
    if not chunk:
      continue

    c = chunk[0]

    if c == "[":
      j = 1
      n = len(chunk)

      while j < n and "0" <= chunk[j] <= "?":
        j += 1

      while j < n and " " <= chunk[j] <= "/":
        j += 1

      if j < n:
        j += 1

      chunk = chunk[j:]
    elif " " <= c <= "/":
      j = 1
      n = len(chunk)

      while j < n and " " <= chunk[j] <= "/":
        j += 1

      if j < n:
        j += 1

      chunk = chunk[j:]
    else:
      chunk = chunk[1:]

    parts += chunk

  return "".join(parts)

def hcenter(s, w, cs=0):
  # provides only starting offset

  # strip escape sequences (primarily, ANSI)
  ss = strip_ansi(s)

  l = 0
  for c in ss:
    if is_east_asian_wide(c):
      l += 2
    elif ord(c) >= 0x1F000:
      l += 2
    else:
      l += 1

  offset = (w - l + cs) // 2

  return " " * offset + s

def print_version():
  while True:
    if is_tty():
      if supports_256_colors():
        flag = "\033[38;5;25m\033[48;5;220m▀\033[0m" * 2
        heart = "\033[1;38;5;212m<3\033[0m"
      else:
        flag = "\U0001F1FA\U0001F1E6"
        heart = "<3"

      row1 = f"\033[1;36m\U0001F3F9 \u300C\uFF31 \uFF35 \uFF29 \uFF36 \uFF25 \uFF32\u300D\u3010{APP_VERSION}\u3011\033[0m"
      row2 = "\033[1;97mMade by \u276EAlternativeOne\u276F\033[0m"
      row3 = f"\033[1;97mFrom {flag} \033[1;97mwith love {heart}\033[0m"
      row42 = "Thank you to Here ForAwhile of terminalphone for inspiration in style choices\n\033[4mhttps://gitlab.com/here_forawhile/terminalphone\033[0m"
      div = "\033[1;35m>>>──>\033[0m"
    else:
      row1 = f"\U0001F3F9 \u300C\uFF31 \uFF35 \uFF29 \uFF36 \uFF25 \uFF32\u300D\u3010{APP_VERSION}\u3011"
      row2 = "Made by \u276EAlternativeOne\u276F"
      row3 = "From \U0001F1FA\U0001F1E6 with love <3"
      row42 = "Thank you to Here ForAwhile of terminalphone for inspiration in style choices\nhttps://gitlab.com/here_forawhile/terminalphone"
      div = ">>>──>"

    print()
    print_divider()

    tw = terminal_width()

    row1 = hcenter(row1, tw)
    row2 = hcenter(row2, tw, -1)
    row3 = hcenter(row3, tw, -1)

    div = hcenter(div, tw, -2)

    print(f"\n{row1}\n\n{div}\n\n{row2}\n\n{div}\n\n{row3}\n\n{row42}\n")

    print_divider()
    print()

    act = prompt_choice(["q"], "Command? ([Q]=Quit): ")

    if act == "q":
      break

def fetch_su_defaults():
  global DEFAULT_KEY, DEFAULT_TABLE

  _, r = get("")
  i1 = r.find("/tpEncrypt")
  i2 = r.rfind("\"", 0, i1) + 1
  i3 = r.find("\"", i1)
  enc_lib_path = r[i2:i3]
  if "?" in enc_lib_path:
    i1 = enc_lib_path.find("?")
    enc_lib_path = enc_lib_path[:i1]

  _, r = get(f"/{enc_lib_path}")
  i1 = r.find("r=r||")
  i2 = r.find("\"", i1) + 1
  i3 = r.find("\"", i2)
  DEFAULT_KEY = r[i2:i3]

  i1 = r.find("e=e||")
  i2 = r.find("\"", i1) + 1
  i3 = r.find("\"", i2)
  DEFAULT_TABLE = r[i2:i3]

def login():
  if not DEFAULT_KEY or not DEFAULT_TABLE:
    fetch_su_defaults()

  epwd = su_encrypt(PASSWORD)
  _, body = post("/?code=7&asyn=1")
  L = parse_lines(body)

  if len(L) < 5:
    return None, None

  auth3, auth4 = L[3], L[4]
  token = js_encode(su_encrypt(auth3, epwd, auth4))

  _, body = post(f"/?code=7&asyn=0&id={token}")

  if not is_success(body):
    return None, None

  '''
  post(f"/?code=7&asyn=1&id={token}")
  '''

  '''
  _, body = post(f"/?code=16&asyn=0&id={token}", "enable")
  gdpr = is_success(body)
  '''

  gdpr_ctx = None
  _, body = post(f"/?code=16&asyn=0&id={token}", "get")
  if is_success(body):
    L = parse_lines(body)
    ee, nn, seq = L[1], L[2], int(L[3])

    def rstr(pool, l):
      limit = 256 - (256 % len(pool))

      res = []
      while len(res) < l:
        bs = os.urandom(l * 2)

        for b in bs:
          if b < limit:
            res.append(pool[b % len(pool)])

            if len(res) == l:
              break

      return "".join(res)

    pool = ''.join(chr(i) for r in [(97,123),(65,91),(48,58)] for i in range(*r))

    aes_key = rstr(pool, 16)
    aes_iv = rstr(pool, 16)

    enc_key = gdpr_rsa_encrypt(f"k={aes_key}&i={aes_iv}", nn, ee)
    post(f"/?code=16&asyn=0&id={token}", f"set {enc_key}")
    gdpr_ctx = (aes_key, aes_iv, nn, ee, seq)

  return token, gdpr_ctx

def glob_newest(dir_path, pattern):
  import fnmatch

  newest = ""
  newest_mtime = 0

  with os.scandir(dir_path) as items:
    for item in items:
      if item.is_file(follow_symlinks=False) and fnmatch.fnmatch(item.name, pattern):
        mtime = item.stat().st_mtime

        if mtime > newest_mtime:
          newest = item.path
          newest_mtime = mtime

  return newest

def mmdb_decode(buf, offset, base):
  ctrl = buf[offset]
  offset += 1
  dtype = (ctrl >> 5) & 0x07

  if dtype == 0:
    dtype = 7 + buf[offset]
    offset += 1

  if dtype == 1:
    sz = (ctrl >> 3) & 0x03
    vvv = ctrl & 0x07

    if sz == 0:
      ptr = (vvv << 8) | buf[offset]
      offset += 1
    elif sz == 1:
      ptr = ((vvv << 16) | (buf[offset] << 8) | buf[offset + 1]) + 2048
      offset += 2
    elif sz == 2:
      ptr = ((vvv << 24) | (buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]) + 526336
      offset += 3
    else:
      ptr = unpack("!I", buf, offset)
      offset += 4

    val, _ = mmdb_decode(buf, base + ptr, base)

    return val, offset

  size = ctrl & 0x1F

  if size == 29:
    size = 29 + buf[offset]
    offset += 1
  elif size == 30:
    size = 285 + unpack("!H", buf, offset)
    offset += 2
  elif size == 31:
    b = buf[offset:offset + 3]
    size = 65821 + (b[0] << 16 | b[1] << 8 | b[2])
    offset += 3

  if dtype == 2:
    val = buf[offset:offset + size].decode("UTF-8")
    offset += size
  elif dtype == 3:
    val = unpack("!d", buf, offset)
    offset += 8
  elif dtype == 4:
    val = buf[offset:offset + size]
    offset += size
  elif dtype in (5, 6, 9, 10):
    val = int.from_bytes(buf[offset:offset + size], "big") if size else 0
    offset += size
  elif dtype == 8:
    val = int.from_bytes(buf[offset:offset + size], "big", signed=(size == 4)) if size else 0
    offset += size
  elif dtype == 7:
    val = {}
    for _ in range(size):
      k, offset = mmdb_decode(buf, offset, base)
      v, offset = mmdb_decode(buf, offset, base)
      val[k] = v
  elif dtype == 11:
    val = []
    for _ in range(size):
      item, offset = mmdb_decode(buf, offset, base)
      val.append(item)
  elif dtype == 14:
    val = size != 0
  elif dtype == 15:
    val = unpack("!f", buf, offset)
    offset += 4
  else:
    val = None
    offset += size

  return val, offset

def mmdb_load(db_path):
  MARKER = b"\xab\xcd\xefMaxMind.com"

  with open(db_path, "rb") as f:
    buf = f.read()

  idx = buf.rfind(MARKER)
  if idx == -1:
    raise ValueError(f"Invalid database")

  meta, _ = mmdb_decode(buf, idx + len(MARKER), idx + len(MARKER))
  node_count = meta["node_count"]
  record_size = meta["record_size"]
  ip_version = meta["ip_version"]
  tree_size = ((record_size * 2) // 8) * node_count
  data_start = tree_size + 16

  return (buf, node_count, record_size, ip_version, tree_size, data_start)

def mmdb_search(db, ip):
  buf, node_count, record_size, ip_version, tree_size, data_start = db

  if ":" in ip:
    parts = ip.split("::")
    left = parts[0].split(":") if parts[0] else []
    right = parts[1].split(":") if len(parts) > 1 and parts[1] else []

    if right and "." in right[-1]:
      v4 = bytes(int(o) for o in right[-1].split("."))
      right = right[:-1] + [f"{(v4[0]<<8)|v4[1]:x}", f"{(v4[2]<<8)|v4[3]:x}"]

    mid = [0] * (8 - len(left) - len(right))
    groups = [int(g, 16) if g else 0 for g in left] + mid + [int(g, 16) if g else 0 for g in right]

    num = 0
    for g in groups:
      num = (num << 16) | g

    packed = num.to_bytes(16, "big")
  else:
    packed = bytes(int(o) for o in ip.split("."))

  bits = []
  for byte in packed:
    for shift in range(7, -1, -1):
      bits.append((byte >> shift) & 1)

  if ip_version == 6 and len(bits) == 32:
    bits = [0] * 96 + bits

  node_bytes = (record_size * 2) // 8
  node = 0
  rec = None

  for bit in bits:
    off = node * node_bytes

    if record_size == 24:
      if bit == 0:
        rv = buf[off] << 16 | buf[off + 1] << 8 | buf[off + 2]
      else:
        rv = buf[off + 3] << 16 | buf[off + 4] << 8 | buf[off + 5]
    elif record_size == 28:
      m = buf[off + 3]

      if bit == 0:
        rv = ((m >> 4) & 0x0F) << 24 | buf[off] << 16 | buf[off + 1] << 8 | buf[off + 2]
      else:
        rv = (m & 0x0F) << 24 | buf[off + 4] << 16 | buf[off + 5] << 8 | buf[off + 6]
    elif record_size == 32:
      rv = unpack("!I", buf, off + (4 if bit else 0))
    else:
      raise ValueError(f"Unsupported record size: {record_size}")

    if rv == node_count:
      break

    if rv > node_count:
      rec, _ = mmdb_decode(buf, (rv - node_count) + tree_size, data_start)
      break

    node = rv

  if not isinstance(rec, dict):
    return None

  return rec

_IP_DB_CACHE = None

def preload_ip_db():
  global _IP_DB_CACHE

  db_file = glob_newest(get_dir(), IP66_DB)

  if not db_file:
    return

  _IP_DB_CACHE = mmdb_load(db_file)

_IP_PROVIDER_CACHE = {}

def cache_ip_provider(func):
  @wraps(func)
  def wrapper(*args, **kwargs):
    ip = args[0]

    if ip in _IP_PROVIDER_CACHE:
      return _IP_PROVIDER_CACHE[ip]

    res = func(*args, **kwargs)

    _IP_PROVIDER_CACHE[ip] = res

    return res
  return wrapper

@cache_ip_provider
def get_ip_provider(ip):
  if ip == "0.0.0.0":
    return None

  if ip_db_preloading_task:
    ip_db_preloading_task.result()

  if not _IP_DB_CACHE:
    return None

  record = mmdb_search(_IP_DB_CACHE, ip)
  if not record:
    return None

  country=record.get('country', {}).get('names', {}).get('en')
  asn=record.get('autonomous_system_organization')

  if not country and not asn:
    return None
  elif not country:
    return asn
  elif not asn:
    return country

  return f"{asn}, {country}"

def color_connection_status(status):
  if not is_tty():
    return status

  if "connected" in status.lower():
    # green
    status = f"\033[1;32m{status}\033[0m"
  elif "disconnected" in status.lower():
    # red
    status = f"\033[1;31m{status}\033[0m"
  else:
    if supports_256_colors():
      # orange
      status = f"\033[1;38;5;208m{status}\033[0m"
    else:
      # yellow
      status = f"\033[1;33m{status}\033[0m"

  return status

def color_ip_provider(provider):
  if not is_tty():
    return provider

  return f"\033[1;35m{provider}\033[0m"

def print_status(token, gdpr_ctx, file=None):
  from functools import partial
  from builtins import print as builtin_print

  print = partial(builtin_print, file=file)

  info = send_request(token, "0|1,0,0#23|1,0,0", gdpr_ctx)

  now = itime()

  fields = [("hardVer", False, True), ("softVer", False, True), ("upTime", True, False), ("status", True, False), ("internetDnsDetect", True, False), ("code", True, False), ("linkType", True, False), ("ip", False, False), ("gateway", False, False), ("dns 0", False, False), ("dns 1", False, False)]
  ret = parse_fields(info.splitlines(), fields)
  hard_ver = ret[0]
  soft_ver = ret[1]
  uptime = ret[2]
  status = ret[3]
  status_dns = ret[4]
  code = ret[5]
  link_type = ret[6]
  wan_ip = ret[7] or "0.0.0.0"
  wan_gateway_ip = ret[8] or "0.0.0.0"
  dns0_ip = ret[9] or "0.0.0.0"
  dns1_ip = ret[10] or "0.0.0.0"

  if hard_ver:
    if "." in hard_ver:
      hv_splits = hard_ver.split()
      for idx in range(len(hv_splits)):
        if "." in hv_splits[idx]:
          break

      hv_splits = hv_splits[idx:]
      hard_ver = " ".join(hv_splits)

    hard_str = f"Hardware: {hard_ver}"
    if not hard_ver.startswith("1"):
      hard_str += "\n[WARNING: untested hardware version. Some functionality could not work]"
    print(hard_str)

  if soft_ver:
    soft_str = f"Firmware: {soft_ver}"
    if not soft_ver.startswith("1"):
      soft_str += "\n[WARNING: untested software version. Some functionality could not work]"
    print(soft_str)

  if gdpr_ctx:
    print("GDPR encryption: enabled")

  print()

  if uptime:
    # ~80% sure that upTime is SNMP's sysUpTime
    print(f"Last reconnected: {time.strftime('%d.%m.%y %H:%M', time.localtime(now - uptime // 100))}")

  status_map = {0: "disconnected", 2: "connecting", 3: "disconnecting"}
  if status == 1:
    print(f"Status: {color_connection_status('connected' if status_dns else 'disconnected')}")
  else:
    print(f"Status: {color_connection_status(status_map.get(status, 'unknown'))}")

  print(f"Detailed status: {color_connection_status(LINK_CODES.get(code, 'unknown'))}")

  print(f"Connection type: {LINK_TYPES.get(link_type, 'Unknown')}")

  print(f"WAN IP: {wan_ip}")

  print(f"WAN Gateway IP: {wan_gateway_ip}")

  dns0_ip_provider = get_ip_provider(dns0_ip)
  dns1_ip_provider = get_ip_provider(dns1_ip)
  print(f"Primary DNS: {dns0_ip}")
  if dns0_ip_provider:
    print(f"[{color_ip_provider(dns0_ip_provider)}]")
  else:
    print("[Cannot establish provider]")
  print(f"Secondary DNS: {dns1_ip}")
  if dns1_ip_provider:
    print(f"[{color_ip_provider(dns1_ip_provider)}]")
  else:
    print("[Cannot establish provider]")

def status_frame(token, gdpr_ctx, width):
  buf = StringIO()
  print("═" * width, file=buf)
  print_status(token, gdpr_ctx, file=buf)
  print("═" * width, "", sep="\n", file=buf)

  return buf.getvalue()

def status_rows(text, width):
  rows = 0
  col = 0
  for ch in strip_ansi(text):
    if ch == "\n":
      rows += 1
      col = 0

      continue

    cells = 2 if is_east_asian_wide(ch) else 1
    if col + cells > width:
      rows += 1
      col = 0

    col += cells

  return rows

class StatusOutput:
  def __init__(self, stream, stop, lock):
    self.stream = stream
    self.stop = stop
    self.lock = lock

  def write(self, text):
    with self.lock:
      if text:
        self.stop.set()

      return self.stream.write(text)

  def __getattr__(self, name):
    return getattr(self.stream, name)

def status_prompt(token, gdpr_ctx, valid, label):
  stream = sys.stdout

  def prompt():
    print_divider()
    print_status(token, gdpr_ctx)
    print_divider()
    print()

    return prompt_choice(valid, label)

  if USE_DEFAULT_INPUT or not is_tty() or not stream.isatty() or not sys.stdin.isatty():
    return prompt()

  try:
    size = os.get_terminal_size(stream.fileno())
  except (OSError, ValueError):
    return prompt()

  frame = status_frame(token, gdpr_ctx, size.columns)
  rows = status_rows(frame + label, size.columns)

  stop = Event()
  lock = Lock()

  def refresh():
    nonlocal rows

    while not stop.wait(STATUS_REFRESH_INTERVAL):
      try:
        if os.get_terminal_size(stream.fileno()) != size:
          return

        new_frame = status_frame(token, gdpr_ctx, size.columns)
        new_rows = status_rows(new_frame + label, size.columns)

        with lock:
          if stop.is_set() or os.get_terminal_size(stream.fileno()) != size:
            return

          up = f"\033[{rows}A" if rows else ""
          stream.write(f"\r{up}\033[J{new_frame}{label}")
          stream.flush()

          rows = new_rows
      except Exception:
        continue

  stream.write(frame + label)
  stream.flush()

  worker = Thread(target=refresh, daemon=True)
  sys.stdout = StatusOutput(stream, stop, lock)

  try:
    worker.start()

    raw = input().strip().lower()
  finally:
    stop.set()

    try:
      if worker.ident is not None:
        worker.join()
    finally:
      sys.stdout = stream

  if raw in valid:
    return raw

  print("\nUnknown command\n")

  return None

# Termux-only
def termux_get_wifi_info():
  try:
    result = subprocess.check_output(
      ["termux-wifi-connectioninfo"],
      universal_newlines=True,
      timeout=5
    )

    return result.replace(": ", ":") if result else result
  except Exception:
    raise OSError

def linux_get_wifi_info():
  interfaces = set()

  base = "/sys/class/net"
  for iface in os.listdir(base):
    path = os.path.join(base, iface)
    if (
      os.path.exists(os.path.join(path, "wireless"))
      or os.path.exists(os.path.join(path, "phy80211"))
    ):
      interfaces.add(iface)

  # fallback
  try:
    with open("/proc/net/wireless") as f:
      lines = f.read().splitlines()
      for line in lines[2:]:
        if ":" in line:
          interfaces.add(line.split(":")[0].strip())
  except OSError:
    pass

  interfaces = sorted(interfaces)
  for iface in interfaces:
    path = os.path.join(base, iface, "carrier")

    try:
      with open(path) as f:
        if f.read().strip() == "1":
          return iface
    except OSError:
      continue

  return None

def check_connected():
  socket_get("")

def main():
  try:
    if is_termux():
      wifi_info = termux_get_wifi_info()
      if '"supplicant_state":"COMPLETED"' not in wifi_info:
        raise OSError
    else:
      try:
        if not linux_get_wifi_info():
          raise OSError
      except OSError:
        raise

      check_connected()
  except OSError:
    print()
    print("Device is not connected to router's network or connection is unstable")

    return

  token, gdpr_ctx = login()
  if not token:
    global DEFAULT_KEY, DEFAULT_TABLE
    DEFAULT_KEY = DEFAULT_TABLE = ""

    token, gdpr_ctx = login()

  if not token:
    print("Login failed")

    return

  print()

  block_left = block_right = "\u2588"
  if is_tty():
    # try to emulate UA flag's colors via terminal escape codes if supported

    if supports_256_colors():
      block_left = f"\033[38;2;0;87;183m{block_left}\033[0m"
      block_right = f"\033[38;2;255;215;0m{block_right}\033[0m"
    else:
      block_left = f"\033[94m{block_left}\033[0m"
      block_right = f"\033[103m{block_right}\033[0m"

  tw = terminal_width()
  div1 = f"{block_left}" * tw
  div2 = f"{block_right}" * tw
  if is_tty():
    welc_text1 = f"\033[1;36m\U0001F3F9 \u300C\uFF31 \uFF35 \uFF29 \uFF36 \uFF25 \uFF32\u300D\033[0m"
    welc_text2 = f"\033[1;35m\u276EArcher C64 Control Toolkit\u276F\033[0m"
    welc_div_text = "\033[1;97m>>>──>\033[0m"
  else:
    welc_text1 = f"\U0001F3F9 \u300C\uFF31 \uFF35 \uFF29 \uFF36 \uFF25 \uFF32\u300D"
    welc_text2 = f"\u276EArcher C64 Control Toolkit\u276F"
    welc_div_text = ">>>──>"

  welc_text1 = hcenter(welc_text1, tw)
  welc_text2 = hcenter(welc_text2, tw)
  welc_div_text = hcenter(welc_div_text, tw)

  print(f"{div1}\n\n{welc_text1}\n{welc_div_text}\n{welc_text2}\n\n{div2}")

  while True:
    print()

    act = status_prompt(
      token, gdpr_ctx,
      ["a", "b", "c", "d", "e", "f", "g", "h", "j", "k", "v", "x", "q"],
      "Command? ([A]=Reboot [B]=WLAN [C]=Devices [D]=Access control [E]=LEDs [F]=WPS [G]=UPnP [H]=Speed monitor [J]=Log [K]=Admin password [V]=Version [X]=Update status [Q]=Quit): ",
    )

    if act == "a":
      cmd_reboot(token, gdpr_ctx)

      return
    elif act == "b":
      cmd_wlan(token, gdpr_ctx)
    elif act == "c":
      cmd_devices(token, gdpr_ctx)
    elif act == "d":
      cmd_access_control(token, gdpr_ctx)
    elif act == "e":
      cmd_led(token, gdpr_ctx)
    elif act == "f":
      cmd_wps(token, gdpr_ctx)
    elif act == "g":
      cmd_upnp(token, gdpr_ctx)
    elif act == "h":
      cmd_speed(token, gdpr_ctx)
    elif act == "j":
      cmd_log(token, gdpr_ctx)
    elif act == "k":
      if cmd_admin_password(token, gdpr_ctx):
        return
    elif act == "v":
      print_version()
    elif act == "x":
      continue
    elif act == "q":
      break

  post(f"/?code=11&asyn=0&id={token}")

  print("\nLogged out")

def color_warning(s):
  if not is_tty():
    return s

  return f"\033[1;93m{s}\033[0m"

def build_oui_lookup():
  csv_file = glob_newest(get_dir(), OUI_DB)

  try:
    with open(csv_file, "rb") as f:
      f.readline()

      for line in f:
        parts = line.split(b",")

        OUI_LOOKUP[parts[1].lower().decode("UTF-8")] = parts[2].rstrip(b"\r\n").strip(b"\"'").decode("UTF-8")
  except:
    pass

def handle_exception(exc_type, exc_val, exc_tb):
  # exc_type and exc_tb are usually Nones

  class_name = getattr(type(exc_val), "__name__", "None")

  message = str(exc_val) or "None"

  if exc_val.__traceback__:
    frame = exc_val.__traceback__

    while frame.tb_next:
      frame = frame.tb_next

    origin_fun_name = frame.tb_frame.f_code.co_name or "None"

    if "<" in origin_fun_name or ">" in origin_fun_name:
      origin_fun_name = "None"
  else:
    origin_fun_name = "None"

  if not isinstance(exc_type, SystemExit):
    print(f"\nSomething went wrong. {class_name} was raised in {origin_fun_name} with following message: {message}")

  print(exc_val)

def compatibility():
  vi = sys.version_info

  if vi < (3, 6):
    print("\nRequires Python 3.6+")

    raise RuntimeError

  sys.excepthook = handle_exception

executor = ThreadPoolExecutor()
ip_db_preloading_task = None
oui_parsing_task = None

if __name__ == "__main__":
  try:
    compatibility()

    compatible = True
  except:
    compatible = False

  try:
    load_config()

    config_loaded = True
  except:
    config_loaded = False

  if compatible and config_loaded:
    if not glob_newest(get_dir(), IP66_DB):
      print(f"{color_warning('Warning')}: put IP66 database as ip66_{{date}}.mmdb to use IP-lookup")

    if not glob_newest(get_dir(), OUI_DB):
      print(f"{color_warning('Warning')}: put OUI database as oui.csv to use MAC address lookup")

  try:
    if not compatible or not config_loaded:
      raise KeyboardInterrupt

    ip_db_preloading_task = executor.submit(preload_ip_db)
    oui_parsing_task = executor.submit(build_oui_lookup)

    main()
  except KeyboardInterrupt:
    print("\nTerminated")
  except BaseException as e:
    handle_exception(None, e, None)

  print()

  if sys.version_info >= (3, 9):
    executor.shutdown(wait=False, cancel_futures=True)
  else:
    # cancel pending tasks manually
    for task in [ip_db_preloading_task, oui_parsing_task]:
      if task:
        task.cancel()

    executor.shutdown(wait=False)

  ex_pr = "Press Enter to exit"
  ex_pr = hcenter(ex_pr, terminal_width())
  input(ex_pr)

  print()


