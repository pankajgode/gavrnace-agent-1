# src/llm/dynamic_risk_analyzer.py

from langchain.chat_models import ChatOpenAI
from langchain.prompts import PromptTemplate
from langchain.chains import LLMChain
import json

class DynamicRiskAnalyzer:
    """
    DYNAMIC risk analysis using LLM + RAG
    No hardcoded rules - context-aware, explainable
    """
    
    def __init__(self, knowledge_base):
        self.knowledge_base = knowledge_base
        self.llm = ChatOpenAI(model="gpt-4", temperature=0.1)
        
        self.risk_prompt = PromptTemplate(
            input_variables=["action", "context", "knowledge", "history"],
            template="""
            You are an AI security expert. Analyze this action dynamically.

            **Action:** {action}
            **Context:** {context}
            **Agent History:** {history}
            **Security Knowledge:** {knowledge}

            Provide risk analysis in JSON:
            {{
                "risk_score": 0-100,
                "risk_category": "Critical|High|Medium|Low",
                "reasoning": "Why this score?",
                "business_impact": "What could happen?",
                "compliance_issues": ["GDPR Art 32", ...],
                "recommendation": "What to do?",
                "confidence": 0.0-1.0
            }}
            """
        )
        
        self.chain = LLMChain(llm=self.llm, prompt=self.risk_prompt)
    
    def analyze(self, action_data):
        """Dynamically analyze risk with RAG context"""
        
        # 1. Get RAG context
        query = f"{action_data.get('action_type')} {action_data.get('target')}"
        docs = self.knowledge_base.similarity_search(query, k=3)
        knowledge = "\n".join([d.page_content for d in docs])
        
        # 2. Get agent history
        history = self._get_history(action_data.get('agent_id'))
        
        # 3. Get context
        context = f"""
        Main Agent: {action_data.get('main_agent')}
        Sub-Agent: {action_data.get('sub_agent')}
        Target: {action_data.get('target')}
        """
        
        # 4. LLM analysis
        response = self.chain.run(
            action=json.dumps(action_data),
            context=context,
            knowledge=knowledge,
            history=history
        )
        
        # 5. Parse and return
        try:
            result = json.loads(response)
            result['llm_used'] = True
            result['rag_sources'] = [d.metadata for d in docs]
            return result
        except:
            return {'risk_score': 50, 'error': 'Parse failed'}
    
    def _get_history(self, agent_id):
        """Get agent history for context"""
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT action_type, target, risk_score, timestamp
                FROM actions
                WHERE agent_id = ?
                ORDER BY timestamp DESC
                LIMIT 5
            """, (agent_id,))
            return [dict(r) for r in cursor.fetchall()]