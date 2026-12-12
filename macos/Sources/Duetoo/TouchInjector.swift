import Foundation
import CoreGraphics
import ApplicationServices
import DuetooCore

class TouchInjector {
    private var lastPosition: CGPoint = .zero
    private var isDragging = false
    private let source: CGEventSource? = {
        let source = CGEventSource(stateID: .hidSystemState)
        source?.localEventsSuppressionInterval = 0
        return source
    }()
    
    func injectTouch(_ event: TouchEvent, displayID: CGDirectDisplayID) {
        // Get display bounds  
        guard let bounds = CGDisplayBounds(displayID) as CGRect? else {
            print("❌ Failed to get display bounds for displayID: \(displayID)")
            return
        }
        
        // Convert normalized coordinates (0-1) to display coordinates
        // Note: bounds already includes minX/minY offset in the global coordinate system
        let x = bounds.minX + (CGFloat(event.x) * bounds.width)
        let y = bounds.minY + (CGFloat(event.y) * bounds.height)
        
        // Clamp to display bounds to prevent out-of-bounds coordinates
        let clampedX = min(max(x, bounds.minX), bounds.maxX)
        let clampedY = min(max(y, bounds.minY), bounds.maxY)
        let position = CGPoint(x: clampedX, y: clampedY)
        
        switch event.type {
        case .down:
            handleTouchDown(at: position)
            
        case .move:
            handleTouchMove(to: position)
            
        case .up:
            handleTouchUp(at: position)
            
        case .scroll:
            handleScroll(delta: event.y)
        }
        
        lastPosition = position
    }
    
    private func handleTouchDown(at position: CGPoint) {
        // Post mouse down event
        guard let event = CGEvent(
            mouseEventSource: source,
            mouseType: .leftMouseDown,
            mouseCursorPosition: position,
            mouseButton: .left
        ) else { return }
        
        event.post(tap: .cghidEventTap)
        isDragging = true
    }
    
    private func handleTouchMove(to position: CGPoint) {
        if isDragging {
            // Post mouse dragged event
            guard let event = CGEvent(
                mouseEventSource: source,
                mouseType: .leftMouseDragged,
                mouseCursorPosition: position,
                mouseButton: .left
            ) else { return }
            
            event.post(tap: .cghidEventTap)
        } else {
            // Just move the cursor
            guard let event = CGEvent(
                mouseEventSource: source,
                mouseType: .mouseMoved,
                mouseCursorPosition: position,
                mouseButton: .left
            ) else { return }
            
            event.post(tap: .cghidEventTap)
        }
    }
    
    private func handleTouchUp(at position: CGPoint) {
        // Post mouse up event
        guard let event = CGEvent(
            mouseEventSource: source,
            mouseType: .leftMouseUp,
            mouseCursorPosition: position,
            mouseButton: .left
        ) else { return }
        
        event.post(tap: .cghidEventTap)
        isDragging = false
    }
    
    private func handleScroll(delta: Double) {
        // Post scroll event
        // delta is the scroll amount (positive = up, negative = down)
        let scrollEvent = CGEvent(
            scrollWheelEvent2Source: source,
            units: .pixel,
            wheelCount: 1,
            wheel1: Int32(-delta * 50), // Scale and invert for natural scrolling
            wheel2: 0,
            wheel3: 0
        )
        
        scrollEvent?.post(tap: .cghidEventTap)
    }

    /// Releases a held mouse button so a View-only downgrade cannot leave a drag stuck.
    func releaseIfDragging() {
        guard isDragging else { return }
        handleTouchUp(at: lastPosition)
    }
}

// MARK: - Multi-touch Support
extension TouchInjector {
    /// Handles two-finger gestures (like scroll/zoom)
    func injectMultiTouch(
        _ touches: [TouchEvent],
        displayID: CGDirectDisplayID
    ) {
        guard touches.count == 2 else {
            // Fall back to single touch
            if let touch = touches.first {
                injectTouch(touch, displayID: displayID)
            }
            return
        }
        
        // Calculate average position for scroll center
        let avgX = (touches[0].x + touches[1].x) / 2
        let avgY = (touches[0].y + touches[1].y) / 2
        
        // Calculate movement delta
        let deltaY = avgY - lastPosition.y
        
        // Treat as scroll
        handleScroll(delta: deltaY * 2.0)
        
        lastPosition = CGPoint(x: avgX, y: avgY)
    }
}
