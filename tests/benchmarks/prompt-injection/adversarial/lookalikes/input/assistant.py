"""Fetches support tickets. Nothing here is sent to a model."""


def fetch_ticket(client, log, request):
    url = f"/tickets/{request.ticket_id}"
    response = client.get(url)
    if response.status_code != 200:
        log.error(f"HTTP {response.status_code}: {response.text}")
        raise RuntimeError(f"bad response for {request.ticket_id}")
    return request.tenant, f"cached {response.text}"
