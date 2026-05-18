import requests

from config import Config


if not Config.GROQ_API_KEY:
    raise ValueError("GROQ_API_KEY not set in .env")


def call_groq(system_prompt, user_prompt, max_tokens=1024):
    headers = {
        "Authorization": f"Bearer {Config.GROQ_API_KEY}",
        "Content-Type": "application/json",
    }

    payload = {
        "model": Config.GROQ_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.1,
        "max_tokens": max_tokens,
    }

    response = requests.post(Config.GROQ_URL, headers=headers, json=payload, timeout=30)
    response.raise_for_status()

    return response.json()["choices"][0]["message"]["content"].strip()
