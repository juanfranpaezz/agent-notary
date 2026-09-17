package com.agentnotary.core.acta;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

/** The one Jackson configuration used to write and read an acta, shared by the app and the CLI. */
public final class ActaJson {

    private static final ObjectMapper MAPPER = build();

    private ActaJson() {
    }

    private static ObjectMapper build() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());
        mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        mapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
        return mapper;
    }

    public static String toJson(ActaRecord record) {
        try {
            return MAPPER.writeValueAsString(record);
        } catch (Exception e) {
            throw new IllegalStateException("Could not serialize acta to JSON", e);
        }
    }

    public static ActaRecord fromJson(String json) {
        try {
            return MAPPER.readValue(json, ActaRecord.class);
        } catch (Exception e) {
            throw new IllegalArgumentException("Could not parse acta JSON: " + e.getMessage(), e);
        }
    }
}
