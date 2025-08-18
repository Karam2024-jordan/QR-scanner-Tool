import requests


def get_redirection_url(url: str) -> tuple[bool, str]:
    try:
        response = requests.get(url, allow_redirects=True, timeout=15)
        if len(response.history) > 0:
            print("[INFO] Redirection detected:")
            for r in response.history:
                print(f"{r.status_code} -> {r.headers.get('Location')}")
            print(f"Final URL: {response.url}")
            return True, response.url
        return False, url
    except Exception as e:
        print(f"[ERROR] Failed to check redirection: {e}")
        return False, url
