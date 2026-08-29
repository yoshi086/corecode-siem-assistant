from typing import Tuple, Dict, Any, Optional, List
from collections import Counter
from app.services.session_manager import ConversationState

class ContextResolver:
    @staticmethod
    def resolve_context(message: str, session: ConversationState) -> Tuple[str, Dict[str, Any], bool, Optional[str]]:
        """
        Returns:
            (augmented_message_text, context_entities, is_ambiguous, ambiguity_prompt)
        """
        lower_msg = message.lower()
        context_entities: Dict[str, Any] = {}
        is_ambiguous = False
        ambiguity_prompt = None

        # 1. Check top generator query ("Which IP generated the most?")
        if "which ip" in lower_msg and ("most" in lower_msg or "top" in lower_msg):
            ip_counts = Counter()
            for res in session.last_results:
                src = res.get("source", {}).get("ip")
                if src:
                    ip_counts[src] += 1
            
            if ip_counts:
                top_ip, count = ip_counts.most_common(1)[0]
                session.current_target_ip = top_ip
                if top_ip not in session.identified_ips:
                    session.identified_ips.append(top_ip)
                
                resp_msg = f"{top_ip} generated the most attempts ({count} attempts)."
                return f"Show activity for IP {top_ip}", {"source_ip": top_ip}, False, resp_msg

        # 2. Check for IP references ("its activity", "this ip", "that ip", "same ip", "previous ip")
        ip_ref = any(ref in lower_msg for ref in ["its ", "it", "this ip", "that ip", "same ip", "previous ip", "those events"])
        if ip_ref:
            if session.current_target_ip:
                context_entities["source_ip"] = session.current_target_ip
            elif len(session.identified_ips) == 1:
                context_entities["source_ip"] = session.identified_ips[0]
                session.current_target_ip = session.identified_ips[0]
            elif len(session.identified_ips) > 1:
                ips_str = ", ".join(session.identified_ips[:3])
                is_ambiguous = True
                ambiguity_prompt = f"I found multiple possible IP addresses ({ips_str}). Which one do you mean?"
                return message, {}, is_ambiguous, ambiguity_prompt

        # 3. Check for User references ("this user", "that user", "same user")
        user_ref = any(ref in lower_msg for ref in ["this user", "that user", "same user", "this account"])
        if user_ref:
            if session.current_target_user:
                context_entities["username"] = session.current_target_user
            elif len(session.identified_users) == 1:
                context_entities["username"] = session.identified_users[0]
                session.current_target_user = session.identified_users[0]
            elif len(session.identified_users) > 1:
                users_str = ", ".join(session.identified_users[:3])
                is_ambiguous = True
                ambiguity_prompt = f"I found multiple possible users ({users_str}). Which one do you mean?"
                return message, {}, is_ambiguous, ambiguity_prompt

        # 4. Check for Host references ("this host", "that host", "same host")
        host_ref = any(ref in lower_msg for ref in ["this host", "that host", "same host", "this workstation"])
        if host_ref:
            if session.current_target_host:
                context_entities["hostname"] = session.current_target_host
            elif len(session.identified_hosts) == 1:
                context_entities["hostname"] = session.identified_hosts[0]
                session.current_target_host = session.identified_hosts[0]

        # 5. Handle Refinements ("only show critical events", "show critical")
        if "critical" in lower_msg and "only" in lower_msg:
            context_entities["severity"] = "critical"
            if session.current_target_ip:
                context_entities["source_ip"] = session.current_target_ip

        # 6. Preserve current target entities for follow-ups (like time range change, activity, etc.)
        if not context_entities.get("source_ip") and session.current_target_ip:
            context_entities["source_ip"] = session.current_target_ip
        if not context_entities.get("username") and session.current_target_user:
            context_entities["username"] = session.current_target_user
        if not context_entities.get("hostname") and session.current_target_host:
            context_entities["hostname"] = session.current_target_host

        # 7. Preserve prior time range if not explicitly overridden
        if "time_range" not in context_entities and session.last_time_range:
            context_entities["time_range"] = session.last_time_range

        return message, context_entities, is_ambiguous, ambiguity_prompt
