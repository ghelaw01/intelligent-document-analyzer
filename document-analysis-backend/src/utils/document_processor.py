import os
import re
import time
import pandas as pd
import numpy as np
from datetime import datetime
from typing import Dict, List, Tuple, Any
import pdfplumber
from docx import Document
import openpyxl
from textblob import TextBlob
from langdetect import detect, LangDetectError
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import KMeans
import nltk
import warnings
warnings.filterwarnings('ignore')

# Download required NLTK data
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt')

try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords')

try:
    nltk.data.find('taggers/averaged_perceptron_tagger')
except LookupError:
    nltk.download('averaged_perceptron_tagger')

from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize, sent_tokenize
from nltk.tag import pos_tag
from nltk.chunk import ne_chunk

class DocumentProcessor:
    """
    Comprehensive document analysis and intelligence extraction system
    """
    
    def __init__(self):
        self.stop_words = set(stopwords.words('english'))
        self.threat_patterns = self._load_threat_patterns()
        self.security_keywords = self._load_security_keywords()
        
    def _load_threat_patterns(self) -> Dict[str, List[str]]:
        """Load threat indicator patterns"""
        return {
            'malware': [
                r'\b(?:virus|trojan|malware|ransomware|spyware|adware|rootkit)\b',
                r'\b(?:backdoor|keylogger|botnet|worm)\b',
                r'\b(?:payload|exploit|shellcode)\b'
            ],
            'network_threats': [
                r'\b(?:ddos|dos attack|sql injection|xss|csrf)\b',
                r'\b(?:phishing|spoofing|man.in.the.middle)\b',
                r'\b(?:port scan|vulnerability scan|penetration test)\b'
            ],
            'data_breach': [
                r'\b(?:data breach|data leak|unauthorized access)\b',
                r'\b(?:credential theft|identity theft|data exfiltration)\b',
                r'\b(?:insider threat|privilege escalation)\b'
            ],
            'suspicious_activity': [
                r'\b(?:suspicious login|failed authentication|brute force)\b',
                r'\b(?:anomalous behavior|unusual traffic|irregular pattern)\b',
                r'\b(?:security incident|security alert|threat detected)\b'
            ],
            'infrastructure': [
                r'\b(?:critical infrastructure|power grid|water system)\b',
                r'\b(?:transportation system|communication network)\b',
                r'\b(?:industrial control|scada|ics)\b'
            ]
        }
    
    def _load_security_keywords(self) -> Dict[str, List[str]]:
        """Load security classification keywords"""
        return {
            'classified': [
                'classified', 'secret', 'top secret', 'confidential',
                'restricted', 'sensitive', 'for official use only',
                'noforn', 'eyes only', 'compartmented'
            ],
            'intelligence': [
                'intelligence', 'surveillance', 'reconnaissance',
                'humint', 'sigint', 'geoint', 'osint', 'masint',
                'counterintelligence', 'covert', 'clandestine'
            ],
            'military': [
                'military', 'defense', 'armed forces', 'national security',
                'homeland security', 'pentagon', 'dod', 'joint chiefs',
                'combatant command', 'special operations'
            ],
            'cyber': [
                'cyber', 'cybersecurity', 'information warfare',
                'cyber attack', 'cyber defense', 'cyber threat',
                'information security', 'network security'
            ]
        }
    
    def extract_text_from_file(self, file_path: str, file_type: str) -> Tuple[str, Dict[str, Any]]:
        """Extract text content from various file types"""
        metadata = {'page_count': 0, 'word_count': 0}
        text_content = ""
        
        try:
            if file_type.lower() == 'pdf':
                text_content, metadata = self._extract_from_pdf(file_path)
            elif file_type.lower() in ['docx', 'doc']:
                text_content, metadata = self._extract_from_docx(file_path)
            elif file_type.lower() in ['xlsx', 'xls']:
                text_content, metadata = self._extract_from_excel(file_path)
            elif file_type.lower() == 'txt':
                text_content, metadata = self._extract_from_txt(file_path)
            else:
                raise ValueError(f"Unsupported file type: {file_type}")
                
        except Exception as e:
            print(f"Error extracting text from {file_path}: {str(e)}")
            
        return text_content, metadata
    
    def _extract_from_pdf(self, file_path: str) -> Tuple[str, Dict[str, Any]]:
        """Extract text from PDF files"""
        text_content = ""
        page_count = 0
        
        with pdfplumber.open(file_path) as pdf:
            page_count = len(pdf.pages)
            for page in pdf.pages:
                page_text = page.extract_text()
                if page_text:
                    text_content += page_text + "\n"
        
        word_count = len(text_content.split())
        return text_content, {'page_count': page_count, 'word_count': word_count}
    
    def _extract_from_docx(self, file_path: str) -> Tuple[str, Dict[str, Any]]:
        """Extract text from DOCX files"""
        doc = Document(file_path)
        text_content = ""
        
        for paragraph in doc.paragraphs:
            text_content += paragraph.text + "\n"
        
        # Extract from tables
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    text_content += cell.text + " "
                text_content += "\n"
        
        word_count = len(text_content.split())
        return text_content, {'page_count': 1, 'word_count': word_count}
    
    def _extract_from_excel(self, file_path: str) -> Tuple[str, Dict[str, Any]]:
        """Extract text from Excel files"""
        workbook = openpyxl.load_workbook(file_path)
        text_content = ""
        
        for sheet_name in workbook.sheetnames:
            sheet = workbook[sheet_name]
            text_content += f"Sheet: {sheet_name}\n"
            
            for row in sheet.iter_rows(values_only=True):
                row_text = " ".join([str(cell) for cell in row if cell is not None])
                text_content += row_text + "\n"
        
        word_count = len(text_content.split())
        return text_content, {'page_count': len(workbook.sheetnames), 'word_count': word_count}
    
    def _extract_from_txt(self, file_path: str) -> Tuple[str, Dict[str, Any]]:
        """Extract text from TXT files"""
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
            text_content = file.read()
        
        word_count = len(text_content.split())
        return text_content, {'page_count': 1, 'word_count': word_count}
    
    def detect_language(self, text: str) -> str:
        """Detect the language of the text"""
        try:
            return detect(text)
        except LangDetectError:
            return 'unknown'
    
    def analyze_sentiment(self, text: str) -> float:
        """Analyze sentiment of the text"""
        blob = TextBlob(text)
        return blob.sentiment.polarity
    
    def extract_entities(self, text: str) -> List[Dict[str, Any]]:
        """Extract named entities from text"""
        entities = []
        
        # Tokenize and tag
        tokens = word_tokenize(text)
        pos_tags = pos_tag(tokens)
        
        # Named entity recognition
        tree = ne_chunk(pos_tags)
        
        current_entity = []
        current_label = None
        
        for item in tree:
            if hasattr(item, 'label'):
                if current_entity:
                    entity_text = ' '.join([token for token, pos in current_entity])
                    entities.append({
                        'text': entity_text,
                        'type': current_label,
                        'confidence': 0.8  # Default confidence for NLTK
                    })
                current_entity = [item[0]]
                current_label = item.label()
            elif current_label:
                current_entity.append(item)
            else:
                if current_entity:
                    entity_text = ' '.join([token for token, pos in current_entity])
                    entities.append({
                        'text': entity_text,
                        'type': current_label,
                        'confidence': 0.8
                    })
                    current_entity = []
                    current_label = None
        
        # Add final entity if exists
        if current_entity and current_label:
            entity_text = ' '.join([token for token, pos in current_entity])
            entities.append({
                'text': entity_text,
                'type': current_label,
                'confidence': 0.8
            })
        
        # Additional pattern-based entity extraction
        entities.extend(self._extract_pattern_entities(text))
        
        return entities
    
    def _extract_pattern_entities(self, text: str) -> List[Dict[str, Any]]:
        """Extract entities using regex patterns"""
        entities = []
        
        patterns = {
            'EMAIL': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'PHONE': r'\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
            'IP_ADDRESS': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'URL': r'https?://(?:[-\w.])+(?:[:\d]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:\w*))?)?',
            'DATE': r'\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})\b',
            'SSN': r'\b\d{3}-\d{2}-\d{4}\b',
            'CREDIT_CARD': r'\b(?:\d{4}[-\s]?){3}\d{4}\b'
        }
        
        for entity_type, pattern in patterns.items():
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                entities.append({
                    'text': match.group(),
                    'type': entity_type,
                    'confidence': 0.9,
                    'start': match.start(),
                    'end': match.end()
                })
        
        return entities
    
    def extract_keywords(self, text: str, max_keywords: int = 20) -> List[Dict[str, float]]:
        """Extract keywords using TF-IDF"""
        # Preprocess text
        sentences = sent_tokenize(text)
        
        if len(sentences) < 2:
            return []
        
        # Create TF-IDF vectorizer
        vectorizer = TfidfVectorizer(
            max_features=max_keywords,
            stop_words='english',
            ngram_range=(1, 2),
            min_df=1,
            max_df=0.8
        )
        
        try:
            tfidf_matrix = vectorizer.fit_transform(sentences)
            feature_names = vectorizer.get_feature_names_out()
            
            # Get average TF-IDF scores
            mean_scores = np.mean(tfidf_matrix.toarray(), axis=0)
            
            # Create keyword list
            keywords = []
            for i, score in enumerate(mean_scores):
                if score > 0:
                    keywords.append({
                        'keyword': feature_names[i],
                        'score': float(score)
                    })
            
            # Sort by score
            keywords.sort(key=lambda x: x['score'], reverse=True)
            return keywords[:max_keywords]
            
        except Exception as e:
            print(f"Error extracting keywords: {str(e)}")
            return []
    
    def detect_threats(self, text: str) -> List[Dict[str, Any]]:
        """Detect threat indicators in text"""
        threats = []
        text_lower = text.lower()
        
        for threat_type, patterns in self.threat_patterns.items():
            for pattern in patterns:
                matches = re.finditer(pattern, text_lower, re.IGNORECASE)
                for match in matches:
                    threats.append({
                        'type': threat_type,
                        'indicator': match.group(),
                        'position': match.start(),
                        'severity': self._assess_threat_severity(threat_type, match.group()),
                        'context': self._get_context(text, match.start(), match.end())
                    })
        
        return threats
    
    def _assess_threat_severity(self, threat_type: str, indicator: str) -> str:
        """Assess the severity of a threat indicator"""
        high_severity_keywords = ['critical', 'severe', 'attack', 'breach', 'exploit']
        medium_severity_keywords = ['suspicious', 'anomalous', 'unusual', 'alert']
        
        indicator_lower = indicator.lower()
        
        if any(keyword in indicator_lower for keyword in high_severity_keywords):
            return 'high'
        elif any(keyword in indicator_lower for keyword in medium_severity_keywords):
            return 'medium'
        else:
            return 'low'
    
    def _get_context(self, text: str, start: int, end: int, context_size: int = 100) -> str:
        """Get context around a match"""
        context_start = max(0, start - context_size)
        context_end = min(len(text), end + context_size)
        return text[context_start:context_end].strip()
    
    def classify_security_level(self, text: str) -> Tuple[str, float]:
        """Classify the security level of the document"""
        text_lower = text.lower()
        classification_scores = {}
        
        for category, keywords in self.security_keywords.items():
            score = 0
            for keyword in keywords:
                count = text_lower.count(keyword.lower())
                score += count * len(keyword.split())  # Weight by keyword length
            classification_scores[category] = score
        
        # Determine classification level
        total_score = sum(classification_scores.values())
        
        if total_score == 0:
            return 'unclassified', 0.0
        
        max_category = max(classification_scores, key=classification_scores.get)
        confidence = classification_scores[max_category] / total_score
        
        # Map to classification levels
        classification_mapping = {
            'classified': 'SECRET',
            'intelligence': 'CONFIDENTIAL',
            'military': 'RESTRICTED',
            'cyber': 'SENSITIVE'
        }
        
        classification = classification_mapping.get(max_category, 'UNCLASSIFIED')
        
        return classification, confidence
    
    def extract_topics(self, text: str, num_topics: int = 5) -> List[Dict[str, Any]]:
        """Extract topics using keyword clustering"""
        keywords = self.extract_keywords(text, max_keywords=50)
        
        if len(keywords) < num_topics:
            return [{'topic': f"Topic {i+1}", 'keywords': keywords[i:i+1], 'score': keywords[i]['score'] if i < len(keywords) else 0} 
                   for i in range(num_topics)]
        
        # Simple topic extraction based on keyword clustering
        keyword_texts = [kw['keyword'] for kw in keywords]
        
        try:
            vectorizer = TfidfVectorizer(stop_words='english', max_features=100)
            X = vectorizer.fit_transform(keyword_texts)
            
            kmeans = KMeans(n_clusters=min(num_topics, len(keywords)), random_state=42)
            clusters = kmeans.fit_predict(X)
            
            topics = []
            for i in range(num_topics):
                cluster_keywords = [keywords[j] for j, cluster in enumerate(clusters) if cluster == i]
                if cluster_keywords:
                    topic_score = np.mean([kw['score'] for kw in cluster_keywords])
                    topics.append({
                        'topic': f"Topic {i+1}",
                        'keywords': cluster_keywords[:5],  # Top 5 keywords per topic
                        'score': float(topic_score)
                    })
            
            return topics
            
        except Exception as e:
            print(f"Error extracting topics: {str(e)}")
            # Fallback: simple grouping
            topics = []
            keywords_per_topic = len(keywords) // num_topics
            for i in range(num_topics):
                start_idx = i * keywords_per_topic
                end_idx = start_idx + keywords_per_topic
                topic_keywords = keywords[start_idx:end_idx]
                
                if topic_keywords:
                    topics.append({
                        'topic': f"Topic {i+1}",
                        'keywords': topic_keywords,
                        'score': np.mean([kw['score'] for kw in topic_keywords])
                    })
            
            return topics
    
    def comprehensive_analysis(self, file_path: str, filename: str) -> Dict[str, Any]:
        """Perform comprehensive document analysis"""
        start_time = time.time()
        
        # Determine file type
        file_extension = filename.split('.')[-1].lower()
        file_size = os.path.getsize(file_path)
        
        # Extract text
        text_content, metadata = self.extract_text_from_file(file_path, file_extension)
        
        if not text_content.strip():
            return {
                'error': 'No text content could be extracted from the document',
                'filename': filename,
                'file_type': file_extension,
                'file_size': file_size
            }
        
        # Perform analysis
        language = self.detect_language(text_content)
        sentiment_score = self.analyze_sentiment(text_content)
        entities = self.extract_entities(text_content)
        keywords = self.extract_keywords(text_content)
        topics = self.extract_topics(text_content)
        threats = self.detect_threats(text_content)
        classification, security_score = self.classify_security_level(text_content)
        
        processing_time = time.time() - start_time
        
        return {
            'filename': filename,
            'file_type': file_extension,
            'file_size': file_size,
            'language': language,
            'text_content': text_content[:1000] + '...' if len(text_content) > 1000 else text_content,  # Truncate for storage
            'word_count': metadata['word_count'],
            'page_count': metadata['page_count'],
            'sentiment_score': sentiment_score,
            'entities': entities,
            'keywords': keywords,
            'topics': topics,
            'threat_indicators': threats,
            'classification_level': classification,
            'security_score': security_score,
            'processing_time': processing_time,
            'processed_at': datetime.utcnow().isoformat()
        }

