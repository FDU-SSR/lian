def save_report(destination):
    with open(destination, "w", encoding="utf-8") as report:
        report.write("item,total\nnotebook,1\n")
