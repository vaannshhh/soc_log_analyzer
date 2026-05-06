import chromadb
from langchain_google_genai import ChatGoogleGenerativeAI
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Initialize local Vector DB (Ephemeral per session as requested)
chroma_client = chromadb.PersistentClient(path="./data/vector_db")
try:
    chroma_client.delete_collection(name="soc_logs")
except Exception:
    pass
collection = chroma_client.get_or_create_collection(name="soc_logs")

def ingest_into_rag(log_entry, new_alerts):
    """Called during log ingestion to store context in the Vector DB."""
    # Create a unique ID for the document
    doc_id = f"{log_entry['timestamp']}_{log_entry.get('source_ip', 'unknown')}_{hash(log_entry['raw_log'])}"
    
    # Format the log and alerts into a readable text chunk
    text_content = f"Log Timestamp: {log_entry['timestamp']}\n"
    text_content += f"Source IP: {log_entry.get('source_ip', 'unknown')}\n"
    text_content += f"Raw Log: {log_entry['raw_log']}\n"
    
    # Find alerts related to this specific log entry
    # (In app.py, alerts might be generated for this log entry)
    related_alerts = [a for a in new_alerts if a['ip_address'] == log_entry.get('source_ip') and a['timestamp'] == log_entry['timestamp']]
    
    if related_alerts:
        text_content += "Alerts Triggered:\n"
        for alert in related_alerts:
            text_content += f"- [{alert['severity']}] {alert['attack_type']}: {alert['description']}\n"
            
    # Add to Vector Database
    try:
        collection.add(
            documents=[text_content],
            metadatas=[{"source_ip": log_entry.get("source_ip", "unknown"), "type": "log"}],
            ids=[doc_id]
        )
    except Exception as e:
        # Ignore if it already exists
        pass

def ask_rag_assistant(user_query):
    """Query the Vector DB and ask the LLM."""
    try:
        # 1. Retrieve top 5 most relevant log chunks
        results = collection.query(query_texts=[user_query], n_results=5)
        
        context_chunks = []
        if results['documents'] and len(results['documents']) > 0:
            context_chunks = results['documents'][0]
        
        context = "\n\n---\n\n".join(context_chunks)
        
        if not context.strip():
            context = "No relevant logs found in the database."
        
        # 2. Prompt the LLM with the context
        prompt = f"""You are an expert SOC Analyst AI. 
        Use the following retrieved logs and alerts from the system to answer the user's question.
        If the answer is not in the logs, say you don't have enough data, but you can still give general cybersecurity advice.
        
        Context Logs:
        {context}
        
        User Question: {user_query}
        """
        
        # 3. Get Answer
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            return "Error: GEMINI_API_KEY not found in environment variables."
            
        llm = ChatGoogleGenerativeAI(model="gemini-2.5-flash", google_api_key=api_key)
        response = llm.invoke(prompt)
        return response.content
    except Exception as e:
        return f"Error querying AI assistant: {str(e)}"
