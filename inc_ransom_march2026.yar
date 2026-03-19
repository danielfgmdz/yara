rule ICN_Ransom_March2026 {
	meta:
		author = ""
		description = ""
		date = ""
	strings:
		$s1 = "' while deleting shadow copies from " ascii wide
		$s2 = "EncryptionAlgoSALSA20AESEncryptionHeader" ascii wide
		$s3 = "' while encrypting file: " ascii wide
		$s4 = "attempted to format a map value before its key" ascii wide
		$s5 = "Successfully deleted shadow copies from @d\\" ascii wide

		$w1 = "keyed events not available" ascii wide
		$w2 = "Decodedmantminusplusexp" ascii wide
		$w3 = "library\\core\\src\\net\\ip_addr.rs" ascii wide
		$w4 = "Successfully killed processes by mask" ascii wide
	condition:
		uint16(0) == 0x5A4D and
		3 of ($s*) and
		2 of ($w*)
}
