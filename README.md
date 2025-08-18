Here’s your updated `README.md` with all the additions you requested, including OpenAPI docs, Mongo Express access, Docker Compose explanation, and testing steps:


Disclaimer: This prototype is intended solely for academic research in cybersecurity.
It must not be used for unauthorized penetration testing or in production environments.
, or any other purpose outside of approved institutional or official channels.
---

````markdown
# 🔍 Malicious URL Detection Service

A lightweight FastAPI-based service that analyzes and classifies URLs for potential malicious behavior using heuristics and a MongoDB-backed cache.

---

## 🚀 Getting Started

### 0. Navigate to Project Root

Open your terminal or command prompt and navigate to the project’s root directory:

```bash
cd path/to/your/malicious-url-detector
````

### 1. Create a Virtual Environment

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv/scripts/activate
 

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Start MongoDB and Mongo Express (Using Docker)

This project requires MongoDB to store URL analysis results and Mongo Express to inspect them visually. Both are provided via Docker Compose.

#### 🐳 Start Services:
#### 🧰 Install Docker & Docker Compose:

**On macOS:**

1. Download Docker Desktop from [https://www.docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop)
2. Install and run Docker Desktop.
3. Docker Compose is included automatically.

**On Windows:**

1. Download Docker Desktop from [https://www.docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop)
2. Install and run Docker Desktop.
3. Enable WSL 2 integration if prompted.
4. Docker Compose is bundled by default.

> Verify installation:

```bash
docker -v
docker-compose -v
```
docker-compose up -d 

This starts the service external dependencies specified in the docker-compose.yaml file that exists in the project root
directory:
```bash

```

* MongoDB at `mongodb://localhost:27018`
* Mongo Express at [http://localhost:8081](http://localhost:8081) /# run database image from docker container

> **Mongo Express** is a web-based admin interface to inspect your MongoDB collections. It connects directly to the MongoDB container defined in the same `docker-compose.yaml`.

> The database is initialized with sample data using `init-phish_urls.js` located in the root directory. You can modify that file to inject new test records.

### 4. Run the Service

```bash
python -m uvicorn main:app --reload
```

Visit your API at: [http://localhost:8000/docs](http://localhost:8000)

---
->                            Run the frontend -> cd frontend -> python -m http.server 3000  -> http://localhost:3000           
## 📬 API Usage

### `POST /malicious/`

Check if a URL is malicious or suspicious.

**Request Example:**

```json
{
  "url": "https://example.com"
}
```

**Response Example:**

```json
{
  "original_url": "https://example.com",
  "unshorten_url": "https://example.com",
  "risk_level": "Low",
  "reasons": [],
  "analysis_steps": [...],
  "decision": "🟢 Safe to visit."
}
```

---

## 📖 API Documentation (OpenAPI)

FastAPI provides an automatically generated OpenAPI specification for the service.

Access it in your browser:

```
http://localhost:8000/docs
```

Use this interactive UI to try out API endpoints easily.

---

## 🗃️ View MongoDB Contents

Use **Mongo Express** to browse the database:

```
http://localhost:8081
```

Navigate to:

```
http://localhost:8081/db/phish_urls/malicious
```

This shows all malicious URL entries, including the preloaded ones from `init-phish_urls.js`.

---

## ✅ How to Test the Service

### 🧪 Test via OpenAPI Docs

1. Open your browser and visit [http://localhost:8000/docs](http://localhost:8000/docs)
2. Expand the **POST /malicious/** section
3. Click **"Try it out"** and test the following scenarios:

#### ✅ Scenario 1 – Safe URL (Low Risk):

```json
{
  "url": "https://www.google.com"
}
```

#### ⚠️ Scenario 2 – Insecure Protocol (Medium Risk):

```json
{
  "url": "http://www.google.com"
}
```

#### 🔴 Scenario 3 – Known Malicious URL (High Risk):

1. Visit: [http://localhost:8081/db/phish\_urls/malicious](http://localhost:8081/db/phish_urls/malicious)
2. Copy a URL that already exists in the DB (e.g., from `init-phish_urls.js`)
3. Example request:

```json
{
  "url": "https://termserviceupdate.com/bellsouth"
}
```

---

## 🛠 Tech Stack

* **FastAPI** – Python web framework
* **MongoDB** – NoSQL database for malicious URLs
* **Mongo Express** – UI for browsing MongoDB data
* **Pydantic** – Schema validation
* **Uvicorn** – ASGI server
* **Docker Compose** – Service orchestration

