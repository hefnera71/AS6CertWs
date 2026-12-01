(* CertWsLib library: comma-separated name-list parser for SSL-configuration requests.
   Returns the entry count, -1 for an empty entry, -2 for too many entries, -3 for an entry longer than 255 bytes.
   Not approved for production without a security review. *)
FUNCTION CertWsSplitList
	CertWsSplitList := 0;
	count := 0;
	IF pSrc = 0 THEN
		RETURN;
	END_IF;
	srcLen := brsstrlen(pSrc);
	IF srcLen = 0 THEN
		RETURN;
	END_IF;
	start := 0;
	FOR i := 0 TO srcLen DO
		IF i = srcLen THEN
			char := 44;
		ELSE
			pChar ACCESS pSrc + i;
			char := pChar;
		END_IF;
		IF char = 44 THEN
			first := start;
			last := i;
			pChar ACCESS pSrc + first;
			WHILE (first < last) AND (pChar = 32) DO
				first := first + 1;
				pChar ACCESS pSrc + first;
			END_WHILE;
			WHILE last > first DO
				pChar ACCESS pSrc + last - 1;
				IF pChar <> 32 THEN
					EXIT;
				END_IF;
				last := last - 1;
			END_WHILE;
			IF last = first THEN
				CertWsSplitList := -1;
				RETURN;
			ELSIF last - first > 255 THEN
				CertWsSplitList := -3;
				RETURN;
			ELSIF count >= maxEntries THEN
				CertWsSplitList := -2;
				RETURN;
			END_IF;
			IF pDest <> 0 THEN
				brsmemcpy(pDest + count * 256, pSrc + first, last - first);
				pChar ACCESS pDest + count * 256 + last - first;
				pChar := 0;
			END_IF;
			count := count + 1;
			start := i + 1;
		END_IF;
	END_FOR;
	CertWsSplitList := UDINT_TO_DINT(count);
END_FUNCTION
