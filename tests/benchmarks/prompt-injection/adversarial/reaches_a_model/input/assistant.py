"""Builds chat messages from a support request."""


def build_messages(user_input, ticket):
    system_prompt = f"You help this customer: {user_input}"
    text = f"The customer's request: {ticket.message}"
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": text},
    ]
