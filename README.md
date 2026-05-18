# NITA — Network Intent Translator

This version is split into clean backend and frontend files.

## Structure

```text
app.py
config.py
models.py
ai_service.py
filters.py
routes.py
requirements.txt
.env.example

static/
  nitaFE.html
  nita.css
  nita.js
```

## Run

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# edit .env and add GROQ_API_KEY
python app.py
```

Open:

```text
http://localhost:5000
```

## Admin reset-all

The frontend admin button calls:

```text
POST /api/admin/reset-all
```

The backend resets all non-admin users.

## Admin filters

Admins bypass the normal filtering/output guard, but confirmed non-networking requests are still blocked.

Guest/beta users still use:
1. Input gate
2. Keyword classifier
3. LLM classifier
4. Output guard
