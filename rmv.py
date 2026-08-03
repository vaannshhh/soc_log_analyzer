import os
import re

def remove_emojis(text):
    pattern = re.compile(
        u"["
        u"\U0001F300-\U0001F5FF"
        u"\U0001F600-\U0001F64F"
        u"\U0001F680-\U0001F6FF"
        u"\U0001F900-\U0001F9FF"
        u"\U0001FA70-\U0001FAFF"
        u"\u2600-\u26FF"
        u"\u2700-\u27BF"
        u"\u2300-\u23FF"
        u"]+", flags=re.UNICODE)
        
    text = text.replace("🛡️", "__SHIELD__")
    text = text.replace("🛡", "__SHIELD__")
    
    text = pattern.sub(r'', text)
    
    text = text.replace('\uFE0F', '')
    
    text = text.replace("__SHIELD__", "🛡️")
    return text

directory = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

for filename in os.listdir(directory):
    if filename.endswith(".html"):
        filepath = os.path.join(directory, filename)
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
            
        new_content = remove_emojis(content)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(new_content)

print("Emojis removed from all HTML templates.")
