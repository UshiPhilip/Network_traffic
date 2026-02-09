import csv
def load_csv():
    with open("network_traffic.log", "r") as logs:
        return [log for log in csv.reader(logs)]