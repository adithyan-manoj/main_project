import os


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


# Server Network Configuration
SERVER_HOST = os.getenv("FEDTHREAT_SERVER_HOST", "0.0.0.0")
SERVER_PORT = int(os.getenv("FEDTHREAT_SERVER_PORT", "8080"))
SERVER_ADDRESS = f"{SERVER_HOST}:{SERVER_PORT}"

# Federated Learning Hyperparameters
NUM_ROUNDS = int(os.getenv("FEDTHREAT_NUM_ROUNDS", "3"))
MIN_FIT_CLIENTS = int(os.getenv("FEDTHREAT_MIN_FIT_CLIENTS", "1"))
MIN_AVAILABLE_CLIENTS = int(os.getenv("FEDTHREAT_MIN_AVAILABLE_CLIENTS", "1"))
MODEL_VERSION = os.getenv("FEDTHREAT_MODEL_VERSION", "v1")

# Transport Security (TLS / mTLS)
# Note: Flower's start_server() accepts (ca_cert, server_cert, server_key).
# Default False so local unit tests run without pre-generated certificates.
ENABLE_MTLS = _env_bool("FEDTHREAT_ENABLE_MTLS", False)
TLS_CA_CERT = os.getenv("FEDTHREAT_TLS_CA_CERT", "")
TLS_SERVER_CERT = os.getenv("FEDTHREAT_TLS_SERVER_CERT", "")
TLS_SERVER_KEY = os.getenv("FEDTHREAT_TLS_SERVER_KEY", "")

# Cohort-Scoped Ephemeral Payload Encryption (AES-256-GCM)
ENABLE_PAYLOAD_ENCRYPTION = _env_bool("FEDTHREAT_ENABLE_PAYLOAD_ENCRYPTION", True)
# "x25519" (Option B: ephemeral ECDH + HKDF-SHA256 forward secrecy) or
# "round_key" (Option A: random 256-bit key transmitted over TLS channel)
KEY_EXCHANGE_MODE = os.getenv("FEDTHREAT_KEY_EXCHANGE", "x25519").strip().lower()
ENCRYPT_DOWNLINK = _env_bool("FEDTHREAT_ENCRYPT_DOWNLINK", True)

# TA-CSFedAvg++ Client Selection Configuration
# Supported modes: "random" | "csfedavg" | "threat_only" | "ta_csfedavg_pp"
SELECTION_MODE = os.getenv("FEDTHREAT_SELECTION_MODE", "ta_csfedavg_pp").strip().lower()
# Dynamic participation policy:
#   K = min(total_available_clients, max(MIN_CLIENTS_PER_ROUND, ceil(CLIENT_SELECTION_FRACTION * total_available_clients)))
CLIENT_SELECTION_FRACTION = float(os.getenv("FEDTHREAT_CLIENT_SELECTION_FRACTION", "0.20"))
MIN_CLIENTS_PER_ROUND = int(os.getenv("FEDTHREAT_MIN_CLIENTS_PER_ROUND", "3"))
# Legacy fixed fallback / display default (used only if caller passes explicit k)
CLIENTS_PER_ROUND = int(os.getenv("FEDTHREAT_CLIENTS_PER_ROUND", str(MIN_CLIENTS_PER_ROUND)))
NUM_ANCHORS = int(os.getenv("FEDTHREAT_NUM_ANCHORS", "1"))

# Signal weights for Threat Value Score: T_k = wN*N_k + wR*R_k + wQ*Q_k + wU*U_k
TA_WEIGHT_NOVELTY = float(os.getenv("FEDTHREAT_WEIGHT_NOVELTY", "0.25"))
TA_WEIGHT_RARITY = float(os.getenv("FEDTHREAT_WEIGHT_RARITY", "0.30"))
TA_WEIGHT_QUALITY = float(os.getenv("FEDTHREAT_WEIGHT_QUALITY", "0.25"))
TA_WEIGHT_UTILITY = float(os.getenv("FEDTHREAT_WEIGHT_UTILITY", "0.20"))
TA_WEIGHTS = {
    "novelty": TA_WEIGHT_NOVELTY,
    "rarity": TA_WEIGHT_RARITY,
    "quality": TA_WEIGHT_QUALITY,
    "utility": TA_WEIGHT_UTILITY,
}

# Exploration, Fairness & Anchor Guardrails
UCB_BETA = float(os.getenv("FEDTHREAT_UCB_BETA", "0.15"))
REPEAT_PENALTY_GAMMA = float(os.getenv("FEDTHREAT_REPEAT_PENALTY_GAMMA", "0.10"))
ANCHOR_MIN_QUALITY = float(os.getenv("FEDTHREAT_ANCHOR_MIN_QUALITY", "0.30"))
TARGET_SAMPLE_COUNT = int(os.getenv("FEDTHREAT_TARGET_SAMPLE_COUNT", "50"))
SELECTION_SEED = int(os.getenv("FEDTHREAT_SELECTION_SEED", "42"))

# Canonical 6-Class MITRE CTI Labels (used for rarity tracking & dashboard views)
MITRE_CLASS_NAMES = {
    "0": "Benign / Defensive",
    "1": "T1498: DoS & Impact",
    "2": "T1110: Brute Force & Creds",
    "3": "T1059: Command & Scripting",
    "4": "T1190: Public-Facing Exploit",
    "5": "T1098: Account Manipulation",
}

# Database & Model Directories
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.getenv("FEDTHREAT_SERVER_DB", os.path.join(DATA_DIR, "server_history.db"))
GLOBAL_MODELS_DIR = os.path.join(BASE_DIR, "models", "global_lora_base")
GLOBAL_CHECKPOINTS_DIR = os.getenv(
    "FEDTHREAT_CHECKPOINTS_DIR",
    os.path.join(BASE_DIR, "models", "global_versions"),
)

# Authenticated Model Distribution Configuration
MODEL_DIST_TOKEN = os.getenv("FEDTHREAT_MODEL_DIST_TOKEN", "")
MODEL_DIST_TOKEN_FILE = os.getenv(
    "FEDTHREAT_MODEL_DIST_TOKEN_FILE",
    os.path.join(DATA_DIR, "model_dist_token.txt"),
)

# Optional Flower gRPC TLS / mTLS Configuration
ENABLE_MTLS = os.getenv("FEDTHREAT_ENABLE_MTLS", "false").strip().lower() in ("1", "true", "yes")
TLS_CA_CERT = os.getenv("FEDTHREAT_TLS_CA_CERT", "")
TLS_SERVER_CERT = os.getenv("FEDTHREAT_TLS_SERVER_CERT", "")
TLS_SERVER_KEY = os.getenv("FEDTHREAT_TLS_SERVER_KEY", "")
