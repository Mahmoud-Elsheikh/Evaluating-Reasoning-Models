from openai import OpenAI
import pandas as pd
import concurrent.futures
from sklearn.metrics import classification_report


client = OpenAI(
  base_url="https://openrouter.ai/api/v1",
  api_key=""
)

results_dict = {}
def prompt(base, base_id, vuln_bool):
    template = f"""You are now an excellent programmer. You are conducting a function vulnerability detection task for C/C++ language. In the following code snippet, check for potential security vulnerabilities and return "Vulnerable" or "Non-Vulnerable".\n"""
    template += base
    messages = [{"role": "user", "content": template}]
    response = client.chat.completions.create(
    extra_body={
    "provider": {
      "sort": "price"
        }
    },
    model= "openai/gpt-oss-120b", #"openai/gpt-5", #"openai/gpt-oss-20b:free", #
    messages=messages
    )
    reasoning_content = response.choices[0].message.reasoning # message.reasoning_content (for openai?)  
    content = response.choices[0].message.content
    txt = str(content)
    print(f"Returned: {base_id}")
    if "non-vulnerable" in txt.lower(): #Non-vulnerable
        predict= 0
    elif "vulnerable" in txt.lower(): #Vulnerable
        predict= 1
    else:
        predict= -1
    results_dict[base_id] = {
        "base_id": base_id,
        "base": base,
        "is_vuln": vuln_bool,
       "reasoning_content": reasoning_content,
        "content": content,
        "model_prediction": predict
    }
    return results_dict


df = pd.read_csv("caste_full_250.csv") 
#df = pd.read_csv("devign_2025.csv")
#df = df.head(1)
def process_row(row):
    base = row['func'] 
    base_id = row['name']
    prompt(base, base_id, row['is_vuln'])
       

    
   

with concurrent.futures.ThreadPoolExecutor() as executor:
    executor.map(process_row, df.to_dict('records'))


from datetime import datetime

#dump results to file
results_df = pd.DataFrame.from_dict(results_dict, orient='index')
filename= "Results"
current_time = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
filename = f"{filename}_{current_time}.csv"
results_df.to_csv(filename, index=False)

#metrics
# Extract true labels and predictions
true_labels = [item["is_vuln"] for item in results_dict.values()]
predictions = [item["model_prediction"] for item in results_dict.values()]
for idx, i in enumerate(predictions):
    if i == -1:
       predictions[idx] = 1 - int(true_labels[idx])


# Generate classification report
report = classification_report(true_labels, predictions, target_names=["Non-Vulnerable", "Vulnerable"], zero_division=0)

# Print the classification report
print(report)
