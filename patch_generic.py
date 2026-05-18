cat > patch_generic.py << 'EOF'
with open("generic.py", "r") as f:
    content = f.read()

old = '''        for analytic_ref in detection_strategy.get("x_mitre_analytic_refs", []):
            analytic = analytics_ids[analytic_ref]
            for log_source_ref in analytic.get("x_mitre_log_source_references", []):
                data_component = dc_lookup[log_source_ref["x_mitre_data_component_ref"]]
                tech_dc_lookup.setdefault(ds_rel["target_ref"], set()).add(data_component["name"])'''

new = '''        for analytic_ref in detection_strategy.get("x_mitre_analytic_refs", []):
            if analytic_ref not in analytics_ids:
                continue
            analytic = analytics_ids[analytic_ref]
            for log_source_ref in analytic.get("x_mitre_log_source_references", []):
                dc_ref = log_source_ref["x_mitre_data_component_ref"]
                if dc_ref not in dc_lookup:
                    continue
                data_component = dc_lookup[dc_ref]
                tech_dc_lookup.setdefault(ds_rel["target_ref"], set()).add(data_component["name"])'''

if old not in content:
    print("ERROR: target block not found — generic.py may differ from expected v2.2.0")
else:
    with open("generic.py", "w") as f:
        f.write(content.replace(old, new))
    print("Patched generic.py successfully.")
EOF

python patch_generic.py
