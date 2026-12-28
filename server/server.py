import logging
from typing import Optional, Tuple
import flwr as fl

try:
    from server.config import (
        SERVER_ADDRESS,
        NUM_ROUNDS,
        MIN_FIT_CLIENTS,
        MIN_AVAILABLE_CLIENTS,
        ENABLE_MTLS,
        TLS_CA_CERT,
        TLS_SERVER_CERT,
        TLS_SERVER_KEY,
        ENABLE_PAYLOAD_ENCRYPTION,
        KEY_EXCHANGE_MODE,
        ENCRYPT_DOWNLINK,
        MODEL_VERSION,
    )
    from server.crypto_utils import load_pem_bytes
    from server.flora_strategy import FLoRAStrategy
    from server.server_registry import ServerRegistry
except ImportError:
    from config import (
        SERVER_ADDRESS,
        NUM_ROUNDS,
        MIN_FIT_CLIENTS,
        MIN_AVAILABLE_CLIENTS,
        ENABLE_MTLS,
        TLS_CA_CERT,
        TLS_SERVER_CERT,
        TLS_SERVER_KEY,
        ENABLE_PAYLOAD_ENCRYPTION,
        KEY_EXCHANGE_MODE,
        ENCRYPT_DOWNLINK,
        MODEL_VERSION,
    )
    from crypto_utils import load_pem_bytes
    from flora_strategy import FLoRAStrategy
    from server_registry import ServerRegistry

logging.basicConfig(level=logging.INFO, format="%(asctime)s [CENTRAL FLOWER SERVER] %(message)s")


def _load_tls_certificates() -> Optional[Tuple[bytes, bytes, bytes]]:
    """Loads (ca_cert, server_cert, server_key) PEM bytes when TLS/mTLS is enabled."""
    if not ENABLE_MTLS:
        return None
    if not (TLS_CA_CERT and TLS_SERVER_CERT and TLS_SERVER_KEY):
        raise ValueError(
            "FEDTHREAT_ENABLE_MTLS=true requires FEDTHREAT_TLS_CA_CERT, "
            "FEDTHREAT_TLS_SERVER_CERT, and FEDTHREAT_TLS_SERVER_KEY to be set."
        )
    return (
        load_pem_bytes(TLS_CA_CERT),
        load_pem_bytes(TLS_SERVER_CERT),
        load_pem_bytes(TLS_SERVER_KEY),
    )


def run_central_server():
    """
    Launches the central FedThreat Federated Learning Orchestration Server.
    Listens on SERVER_ADDRESS and logs state to SQLite ServerRegistry.
    """
    logging.info("=" * 65)
    logging.info("   🚀 FEDTHREAT CENTRAL FEDERATED AGGREGATOR SERVER 🚀")
    logging.info("=" * 65)
    logging.info(f"Host Address:         {SERVER_ADDRESS}")
    logging.info(f"Target FL Rounds:     {NUM_ROUNDS}")
    logging.info(f"Min Participating:    {MIN_FIT_CLIENTS}")
    logging.info(f"TLS/mTLS Enabled:     {ENABLE_MTLS}")
    logging.info(f"Payload Encryption:   {ENABLE_PAYLOAD_ENCRYPTION} ({KEY_EXCHANGE_MODE})")
    logging.info(f"Encrypt Downlink:     {ENCRYPT_DOWNLINK}")

    registry = ServerRegistry()
    certificates = _load_tls_certificates()
    if KEY_EXCHANGE_MODE == "round_key" and ENABLE_PAYLOAD_ENCRYPTION and not ENABLE_MTLS:
        logging.warning(
            "Option A (round_key) is active with TLS disabled. Enable FEDTHREAT_ENABLE_MTLS=true "
            "or use FEDTHREAT_KEY_EXCHANGE=x25519 for production deployments."
        )

    registry.log_event(
        "SERVER_START",
        f"Flower server starting on {SERVER_ADDRESS} (tls={ENABLE_MTLS}, "
        f"enc={ENABLE_PAYLOAD_ENCRYPTION}, kex={KEY_EXCHANGE_MODE})",
    )

    strategy = FLoRAStrategy(
        registry=registry,
        min_fit_clients=MIN_FIT_CLIENTS,
        min_available_clients=MIN_AVAILABLE_CLIENTS,
        enable_encryption=ENABLE_PAYLOAD_ENCRYPTION,
        key_exchange=KEY_EXCHANGE_MODE,
        encrypt_downlink=ENCRYPT_DOWNLINK,
        model_version=MODEL_VERSION,
    )

    try:
        fl.server.start_server(
            server_address=SERVER_ADDRESS,
            strategy=strategy,
            config=fl.server.ServerConfig(num_rounds=NUM_ROUNDS),
            certificates=certificates,
        )
    except Exception as e:
        logging.error(f"Server execution error: {e}")
        registry.log_event("SERVER_ERROR", str(e), level="ERROR")
    finally:
        registry.log_event("SERVER_STOPPED", "Flower server terminated.")
        logging.info("Server process concluded.")


if __name__ == "__main__":
    run_central_server()
