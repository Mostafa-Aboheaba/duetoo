package com.dutoo.dutoo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class TouchHandlerTest {
    @Test
    fun downMoveUpAndScrollUpdateCurrentEvent() {
        val handler = TouchHandler()
        handler.handleDown(0.1f, 0.2f)
        assertEquals(TouchEventType.DOWN, handler.currentEvent!!.type)
        assertEquals(0.1f, handler.currentEvent!!.x)
        assertEquals(0.2f, handler.currentEvent!!.y)

        handler.handleMove(0.3f, 0.4f)
        assertEquals(TouchEventType.MOVE, handler.currentEvent!!.type)

        handler.handleUp(0.5f, 0.6f)
        assertEquals(TouchEventType.UP, handler.currentEvent!!.type)

        handler.handleDown(0f, 0.25f)
        handler.handleScroll(0.55f)
        assertNotNull(handler.currentEvent)
        assertEquals(TouchEventType.SCROLL, handler.currentEvent!!.type)
        assertEquals(0.30f, handler.currentEvent!!.y, 0.0001f)
    }
}
