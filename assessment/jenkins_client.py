"""Local-only Jenkins HTTP client with CSRF crumbs and authenticated sessions."""
import base64
import http.cookiejar
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class Jenkins:
    def __init__(self, credentials, base="http://127.0.0.1:18090"):
        if base not in ("http://127.0.0.1:18090", "http://cloud-native-lab-jenkins:8080"):
            raise ValueError("Refusing non-laboratory Jenkins endpoint")
        self.base = base
        self.authorization = "Basic " + base64.b64encode((credentials["username"] + ":" + credentials["password"]).encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, path, method="GET", data=None, crumb=True):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Expected local relative API path")
        headers = {"Authorization": self.authorization}
        if method == "POST" and crumb:
            code, payload, _ = self.request("/crumbIssuer/api/json")
            if code != 200:
                raise RuntimeError(f"Jenkins CSRF session unavailable: HTTP {code}")
            token = json.loads(payload)
            headers[token["crumbRequestField"]] = token["crumb"]
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        if method == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(self.base + path, headers=headers, method=method, data=data if data is not None else (b"" if method == "POST" else None))
        try:
            with self.opener.open(request, timeout=30) as response:
                return response.status, response.read(), dict(response.headers)
        except urllib.error.HTTPError as error:
            return error.code, error.read(), dict(error.headers)

    def get(self, path):
        code, data, _ = self.request(path)
        if code != 200:
            raise RuntimeError(f"Jenkins GET {path}: HTTP {code}")
        return json.loads(data)

    def trigger(self, job, params):
        code, _, headers = self.request(f"/job/{job}/buildWithParameters", "POST", params)
        if code not in (200, 201, 302):
            raise RuntimeError(f"Job trigger rejected: {job}, HTTP {code}")
        queue_path = urllib.parse.urlsplit(headers["Location"]).path
        for _ in range(180):
            item = self.get(queue_path.rstrip("/") + "/api/json")
            if item.get("cancelled"):
                raise RuntimeError(f"Jenkins cancelled {job}")
            if item.get("executable"):
                return item["executable"]["number"]
            time.sleep(2)
        raise RuntimeError(f"Jenkins queue timeout: {job}")

    def wait(self, job, number, timeout=5400):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = self.get(f"/job/{job}/{number}/api/json")
            if not result["building"]:
                return result
            time.sleep(3)
        raise RuntimeError(f"Job timeout: {job}/{number}")
