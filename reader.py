import csv

def load_csv(path):
    with open(path, "r") as logs:
        return [log for log in csv.reader(logs)]

