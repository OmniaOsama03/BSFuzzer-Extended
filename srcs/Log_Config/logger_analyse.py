# Portable root bootstrap: the repository may live in any directory.
from pathlib import Path as _ProjectPath
import sys as _project_sys
_project_sys.path.insert(0, str(_ProjectPath(__file__).resolve().parents[2]))
from BSFuzz.project_paths import project_path, expand_project_paths


input_file_path = project_path("result/log_file/Cypress/test_all.txt")
output_file_path = project_path("result/log_file/Cypress/test_analysis.txt")


with open(input_file_path, 'r') as infile:
    lines = infile.readlines()

# Add line numbers
numbered_lines = [f"{idx + 1}: {line}" for idx, line in enumerate(lines)]

# Save to the same output file
with open(input_file_path, 'w') as outfile:
    outfile.writelines(numbered_lines)




# Define the target patterns
pre_end = '-----------------Pre End-----------------'
post_start = '-----------------Post Start-----------------'
rx_btle = 'RX <--- BTLE / BTLE_DATA '
fail = 'TX ---> BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_Failed'

# Open the input file and filter the lines
with open(input_file_path, 'r') as infile, open(output_file_path, 'w') as outfile:
    for line in infile:
        if pre_end in line or post_start in line or rx_btle in line or fail in line:
            outfile.write(line)