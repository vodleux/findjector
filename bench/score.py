import json
import os
import sys
from urllib.parse import urlparse


def normalise(url):
    path = urlparse(url).path or "/"
    return path if path.endswith("/") else path + "/"


def findjector(path):
    with open(path) as handle:
        report = json.load(handle)
    return {normalise(record["url"]) for host in report["hosts"] for record in host["content"]}


def ffuf(path):
    with open(path) as handle:
        return {normalise(item["url"]) for item in json.load(handle).get("results", [])}


def feroxbuster(path):
    found = set()
    with open(path) as handle:
        for line in handle:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if item.get("type") == "response" and item.get("status", 0) < 400:
                found.add(normalise(item["url"]))
    return found


def katana(path):
    found = set()
    with open(path) as handle:
        for line in handle:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            endpoint = item.get("request", {}).get("endpoint")
            status = item.get("response", {}).get("status_code", 200)
            if endpoint and status < 400:
                found.add(normalise(endpoint))
    return found


PARSERS = {
    "findjector": ("findjector-{}.json", findjector),
    "ffuf": ("ffuf-{}.json", ffuf),
    "feroxbuster": ("feroxbuster-{}.json", feroxbuster),
    "katana": ("katana-{}.jsonl", katana),
}


def main(directory):
    with open(os.path.join(directory, "truth.txt")) as handle:
        truth = {line.strip() for line in handle if line.strip()}
    timings = {}
    with open(os.path.join(directory, "timings.txt")) as handle:
        for line in handle:
            tool, label, start, end, requests = line.split()
            timings[(tool, label)] = (float(end) - float(start), requests)
    print(f"{'tool':<12} {'site':<6} {'found':>5} {'true':>5} {'false':>5} {'recall':>7} {'requests':>9} {'seconds':>8}")
    for (tool, label), (seconds, requests) in sorted(timings.items()):
        pattern, parser = PARSERS[tool]
        path = os.path.join(directory, pattern.format(label))
        found = parser(path) - {"/"} if os.path.exists(path) else set()
        true_positives = len(found & truth)
        false_positives = len(found - truth)
        recall = true_positives / len(truth)
        print(f"{tool:<12} {label:<6} {len(found):>5} {true_positives:>5} {false_positives:>5} {recall:>7.0%} {requests:>9} {seconds:>8.1f}")


if __name__ == "__main__":
    main(sys.argv[1])
