ACQUISITION_VM_LIMITATION = (
    "The acquisition VM was not built on this development PC. "
    "A guest that cannot reach the host cannot fetch the required localhost fixture, "
    "and giving that guest host or LAN reach would weaken isolation. "
    "Public internet sample URLs were not downloaded. "
    "URL intake on this PC uses a localhost fixture fetched by the worker, not by the browser or control-plane API."
)


def acquisition_status() -> dict:
    return {
        "present": False,
        "built": False,
        "network_adapter": "none",
        "host_or_lan_reach": False,
        "public_download": False,
        "preflight": "not_applicable",
        "limitation": ACQUISITION_VM_LIMITATION,
    }
