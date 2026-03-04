import re
from urllib.parse import urlparse
def has_ip_address(url):
    pattern = r'^(?:http|https)://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/.*)?$'
    return re.match(pattern, url) is not None

def has_suspicious_port(url):
    keywords = ['login', 'admin', 'secure', 'account', 'update', 'verify']
    parsed_url = urlparse(url)
    for keyword in keywords:
        if keyword in parsed_url.path.lower():
            return True
    return False
def too_many_subdomains(url):
    parsed_url = urlparse(url)
    domain_parts = parsed_url.netloc.split('.')
    return len(domain_parts) > 3
def url_too_long(url):
    return len(url) > 75


def phising_score(url):
    score = 0
    if has_ip_address(url):
        score += 1
    if has_suspicious_port(url):
        score += 1
    if too_many_subdomains(url):
        score += 1
    if url_too_long(url):
        score += 1
    return score

def analyze_url(url):
    score = phising_score(url)
    if score == 0:
        return "Safe"
    elif score == 1:
        return "Low Risk"
    elif score == 2:
        return "Medium Risk"
    else:
        return "High Risk"
    
    url = input("Enter a URL to analyze: ")
    result = analyze_url(url)
    print(result)
