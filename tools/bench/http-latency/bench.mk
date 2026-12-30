# Extra target for make -C src/backend-c -f Makefile -f ../../tools/bench/http-latency/bench.mk
.PHONY: bench_http_latency
bench_http_latency: $(BUILDDIR)/bench-http-latency

LATENCY_DIR := ../../tools/bench/http-latency
$(BUILDDIR)/bench-http-latency: $(LATENCY_DIR)/server.c $(LATENCY_DIR)/bench.mk $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--wrap=epoll_wait,--wrap=sendmsg \
	    -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

-include $(BUILDDIR)/bench-http-latency.d
