package com.dutoo.dutoo.protocol

object DevicePermission {
    const val VIEW_ONLY = 0
    const val CONTROL = 1
}

/** Client-side courtesy: do not send touches while view-only. */
object PermissionPolicy {
    fun shouldSendTouches(permission: Int): Boolean = permission == DevicePermission.CONTROL
}
