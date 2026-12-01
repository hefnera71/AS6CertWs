(* CertWsLib library: appends ,"fieldName":["a","b"] to a JSON buffer.
   Not approved for production without a security review. *)
FUNCTION CertWsJsonAddStringList
	CertWsJsonAddStringList := FALSE;
	IF (pDest = 0) OR ((pList = 0) AND (count > 0)) THEN
		RETURN;
	END_IF;
	field := ',"';
	brsstrcat(ADR(field), ADR(fieldName));
	brsstrcat(ADR(field), ADR('":['));
	IF brsstrlen(pDest) + brsstrlen(ADR(field)) + 2 >= destSize THEN
		RETURN;
	END_IF;
	brsstrcat(pDest, ADR(field));
	FOR i := 0 TO count DO
		IF i = count THEN
			EXIT;
		END_IF;
		IF NOT CertWsJsonEscape(pList + i * entrySize, ADR(escaped), SIZEOF(escaped)) THEN
			EXIT;
		END_IF;
		(* Reserve room for separator, quotes and the closing bracket. *)
		IF brsstrlen(pDest) + brsstrlen(ADR(escaped)) + 5 >= destSize THEN
			EXIT;
		END_IF;
		IF i > 0 THEN
			brsstrcat(pDest, ADR(','));
		END_IF;
		brsstrcat(pDest, ADR('"'));
		brsstrcat(pDest, ADR(escaped));
		brsstrcat(pDest, ADR('"'));
	END_FOR;
	brsstrcat(pDest, ADR(']'));
	CertWsJsonAddStringList := TRUE;
END_FUNCTION
