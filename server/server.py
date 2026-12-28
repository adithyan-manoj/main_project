import logging
from typing import Optional, Tuple
import flwr as fl

try:
    from server.config import (
        SERVER_ADDRESS,
        NUM_ROUNDS,
        MIN_FIT_CLIENTS,
        MIN_AVAILABLE_CLIENTS,
        SELECTION_MODE,
        CLIENT_SELECTION_FRACTION,
        MIN_CLIENTS_PER_ROUND,
        NUM_ANCHORS,
        GLOBAL_CHECKPOINTS_DIR,
        ENABLE_MTLS,
        TLS_CA_CERT,
        TLS_SERVER_CERT,
        TLS_SERVER_KEY,
    )
    from server.crypto_utils import load_pem_bytes
    from server.flora_strategy import FLoRAStrategy
    from server.model_store import GlobalModelStore, get_or_create_dist_token
    from server.server_registry import ServerRegistry
except ImportError:
    from config import (
        SERVER_ADDRESS,
        NUM_ROUNDS,
        MIN_FIT_CLIENTS,
        MIN_AVAILABLE_CLIENTS,
        SELECTION_MODE,
        CLIENT_SELECTION_FRACTION,
        MIN_CLIENTS_PER_ROUND,
        NUM_ANCHORS,
        GLOBAL_CHECKPOINTS_DIR,
        ENABLE_MTLS,
        TLS_CA_CERT,
        TLS_SERVER_CERT,
        TLS_SERVER_KEY,
    )
    from crypto_utils import load_pem_bytes
    from flora_strategy import FLoRAStrategy
    from model_store import GlobalModelStore, get_or_create_dist_token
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
    Listens on SERVER_ADDRESS, runs TA-CSFedAvg++ client selection, and logs
    all state/decisions to SQLite ServerRegistry.
    """
    logging.info("=" * 65)
    logging.info("   FEDTHREAT CENTRAL FEDERATED AGGREGATOR SERVER")
    logging.info("=" * 65)
    logging.info(f"Host Address:         {SERVER_ADDRESS}")
    logging.info(f"Target FL Rounds:     {NUM_ROUNDS}")
    logging.info(f"Min Participating:    {MIN_FIT_CLIENTS}")
    logging.info(f"Selection Mode:       {SELECTION_MODE}")
    logging.info(
        f"Dynamic Participation: {CLIENT_SELECTION_FRACTION * 100:.0f}% "
        f"(min K={MIN_CLIENTS_PER_ROUND}, Anchors={NUM_ANCHORS})"
    )

    registry = ServerRegistry()
    model_store = GlobalModelStore(base_dir=GLOBAL_CHECKPOINTS_DIR, registry=registry)
    get_or_create_dist_token()
    latest_meta = model_store.get_latest_metadata()
    logging.info(
        f"Global Checkpoints:   {GLOBAL_CHECKPOINTS_DIR} "
        f"(latest={'v' + str(latest_meta['version']) if latest_meta else 'none'})"
    )
    registry.log_event(
        "SERVER_START",
        (
            f"Flower server starting on {SERVER_ADDRESS} "
            f"[mode={SELECTION_MODE}, fraction={CLIENT_SELECTION_FRACTION:.2f}, min_K={MIN_CLIENTS_PER_ROUND}]"
        ),
    )

    strategy = FLoRAStrategy(
        registry=registry,
        min_fit_clients=MIN_FIT_CLIENTS,
        min_available_clients=MIN_AVAILABLE_CLIENTS,
        selection_mode=SELECTION_MODE,
        selection_fraction=CLIENT_SELECTION_FRACTION,
        min_clients_per_round=MIN_CLIENTS_PER_ROUND,
        num_anchors=NUM_ANCHORS,
        model_store=model_store,
    )

    certificates = _load_tls_certificates()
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
