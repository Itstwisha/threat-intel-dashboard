import json

def map_to_mitre(tags):
    with open("data/mitre_mapping.json", "r") as f:
        mapping = json.load(f)

    techniques = []

    for tag in tags:
        tag_lower = tag.lower()
        for keyword, mitre_ids in mapping.items():
            if keyword in tag_lower:  # <— partial word match
                techniques.extend(mitre_ids)

    return list(set(techniques))
