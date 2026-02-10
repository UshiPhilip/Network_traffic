import datetime

"""
Checking functions
"""

def get_external_ip(logs):
    """
    return a list of IPs that they are external IPs.
    """
    external_ip = [log[1] for log in logs if not log[1].startswith("192.168.") and not log[1].startswith("10.")]
    return external_ip

def night_activity(logs):
    """
    return a list with IPs that active at night.
    """
    return list(map(lambda log: log[1], filter(lambda log: datetime.datetime.strptime(log[0], "%Y-%m-%d %H:%M:%S").time() <= datetime.time(6, 0, 0), logs)))
