# The assignment shares the existing zend_string; it is not a new allocation.
# Capture allocation-class metadata *within the producer request*, never after it.
{
    print
    if (index($0, "PS(session_started_filename) = zend_string_copy(session_started_filename);") > 0) {
        print "#if defined(__SANITIZE_ADDRESS__)"
        print "        {"
        print "            zend_string *p = PS(session_started_filename);"
        print "            FILE *f = fopen(\"/opt/php/r2direct/sessions/native-filename-origin.log\", \"a\");"
        print "            if (f) {"
        print "                fprintf(f, \"R2_FILENAME_ORIGIN pid=%ld shared_source=%d interned=%d persistent=%d refcount=%u poisoned=%d\\n\","
        print "                    (long)getpid(), p == session_started_filename, (int)ZSTR_IS_INTERNED(p),"
        print "                    !!(GC_FLAGS(p) & IS_STR_PERSISTENT), (unsigned)zend_string_refcount(p),"
        print "                    __asan_address_is_poisoned(p));"
        print "                fclose(f);"
        print "            }"
        print "        }"
        print "#endif"
        n++
    }
}
END { if (n != 1) { print "R2 filename assignment anchor mismatch: " n > "/dev/stderr"; exit 3 } }
