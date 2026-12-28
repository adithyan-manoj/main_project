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

# Database & Model Directories
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.getenv("FEDTHREAT_SERVER_DB", os.path.join(DATA_DIR, "server_history.db"))
GLOBAL_MODELS_DIR = os.path.join(BASE_DIR, "models", "global_lora_base")

